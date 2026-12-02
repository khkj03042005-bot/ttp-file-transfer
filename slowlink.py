"""
먼 곳과의 연결을 흉내 내는 TCP 중계기 (병렬 전송 실험용)

같은 컴퓨터(localhost)에서는 왕복 시간(RTT)이 0에 가까워서 연결 하나로 이미 충분히 빠릅니다.
병렬 전송이 왜 필요한지 보려면 '멀리 있는 서버'가 필요한데, 해외 서버를 쓸 수는 없으니
송신자와 서버 사이에 이 중계기를 끼워 거리를 흉내 냅니다.

    python server.py --port 9000
    python slowlink.py --listen 9100 --target 9000 --delay-ms 20 --window-kb 64
    python client.py 파일 --port 9100 --parallel 4

중계기가 하는 일 (연결 하나, 한 방향마다):
    delay    지나가는 데이터를 이 시간만큼 늦게 내보냄 (편도). 왕복(RTT) = 2 × delay
    window   '아직 상대가 받았다고 확인 안 된 데이터'를 이만큼만 허용 (연결마다). 가득 차면 보내는 쪽을 멈춤
             → 연결 하나의 속도 ≈ window / RTT.   (진짜 TCP의 수신 창과 같은 원리)
    rate     모든 연결이 '함께' 쓰는 회선 속도 상한 (바이트/초). 0이면 무제한.
             → 연결을 늘려도 이 값을 넘을 수는 없음 (회선이 가득 차면 병렬의 이득이 끝남)

이것은 '흉내'입니다. 실제 인터넷에서는 손실로 줄어드는 혼잡 창, 혼잡 제어, 다른 사람들의 트래픽도 영향을 주지만
창 크기와 RTT가 속도를 정한다는 핵심 원리는 그대로 드러납니다.
"""

import argparse
import queue
import socket
import threading
import time
from collections import deque


class SharedRate:
    """모든 연결이 함께 쓰는 회선 속도 제한 (rate 바이트/초)"""

    def __init__(self, rate: float):
        self.rate = rate
        self._lock = threading.Lock()
        self._free_at = 0.0           # 회선이 다음에 비는 시각

    def take(self, n: int) -> None:
        if not self.rate:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._free_at)
            self._free_at = start + n / self.rate
        if start > now:
            time.sleep(start - now)


def pipe(src, dst, delay: float, window: int, link: SharedRate) -> None:
    """src에서 읽어 dst로 보내되, 지연·창 크기·회선 속도 제한을 적용합니다 (한 방향)."""
    q: queue.Queue = queue.Queue()
    cv = threading.Condition()
    acks: deque = deque()             # (확인이 돌아오는 시각, 바이트 수)
    inflight = 0                      # 보냈지만 아직 '확인 안 된' 바이트

    def writer() -> None:
        try:
            while (item := q.get()) is not None:
                due, data = item
                if (wait := due - time.monotonic()) > 0:
                    time.sleep(wait)                  # 거리만큼 늦게 도착
                link.take(len(data))                  # 회선을 나눠 쓰는 시간
                dst.sendall(data)
                with cv:
                    acks.append((time.monotonic() + delay, len(data)))   # 확인이 돌아오는 데 delay
                    cv.notify_all()
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    w = threading.Thread(target=writer, daemon=True)
    w.start()
    try:
        while True:
            with cv:
                while True:
                    now = time.monotonic()
                    while acks and acks[0][0] <= now:
                        inflight -= acks.popleft()[1]
                    if inflight < window:
                        break
                    cv.wait((acks[0][0] - now) if acks else 0.05)     # 창이 가득: 확인이 올 때까지 멈춤
                room = window - inflight
            data = src.recv(min(65536, room))
            if not data:
                break
            with cv:
                inflight += len(data)
            q.put((time.monotonic() + delay, data))
    except OSError:
        pass
    finally:
        q.put(None)
        w.join()


def handle(conn, target, delay, window, link) -> None:
    try:
        up = socket.create_connection(target)
    except OSError:
        conn.close()
        return
    with conn, up:
        t = threading.Thread(target=pipe, args=(conn, up, delay, window, link), daemon=True)
        t.start()
        pipe(up, conn, delay, window, link)
        t.join()


def start_slowlink(listen_port: int, target_port: int, delay_ms: float = 20, window_kb: int = 64,
                   rate: float = 0, target_host: str = "127.0.0.1"):
    """중계기를 백그라운드 스레드로 시작하고 listen 소켓을 돌려줍니다 (닫으면 중계기가 멈춤)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", listen_port))
    srv.listen()
    srv.settimeout(0.5)
    link = SharedRate(rate)

    def loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=handle, daemon=True, args=(
                conn, (target_host, target_port), delay_ms / 1000, window_kb * 1024, link)).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def main() -> None:
    parser = argparse.ArgumentParser(description="먼 곳과의 연결을 흉내 내는 TCP 중계기")
    parser.add_argument("--listen", type=int, default=9100, help="클라이언트가 접속할 포트")
    parser.add_argument("--target", type=int, default=9000, help="진짜 서버 포트")
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--delay-ms", type=float, default=20, help="편도 지연(밀리초). 왕복은 2배")
    parser.add_argument("--window-kb", type=int, default=64, help="연결 하나가 '확인 전'에 보낼 수 있는 양(KB)")
    parser.add_argument("--rate-mb", type=float, default=0, help="모든 연결이 나눠 쓰는 회선 속도(MB/s). 0이면 무제한")
    args = parser.parse_args()

    srv = start_slowlink(args.listen, args.target, args.delay_ms, args.window_kb,
                         args.rate_mb * 1024 * 1024, args.target_host)
    rtt = 2 * args.delay_ms
    per_conn = args.window_kb * 1024 / (rtt / 1000) / 1024 / 1024
    print(f"중계기 대기 중: 127.0.0.1:{args.listen} → {args.target_host}:{args.target}")
    print(f"  왕복 {rtt:g}ms, 연결당 창 {args.window_kb}KB → 연결 하나의 속도 상한 약 {per_conn:.2f} MB/s"
          + (f", 회선 전체 {args.rate_mb:g} MB/s" if args.rate_mb else ""))
    print("  (종료: Ctrl+C)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n중계기를 종료합니다.")
        srv.close()


if __name__ == "__main__":
    main()
