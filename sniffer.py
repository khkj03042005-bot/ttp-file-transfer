"""
도청 실험용 중계기 (sniffer)

클라이언트와 서버 사이에 끼어서, 지나가는 바이트를 몰래 들여다봅니다.
Wi-Fi 공유기나 중간 네트워크 장비가 하는 일과 같습니다. TLS가 왜 필요한지 눈으로 확인해 보세요.

    # 터미널 1: 서버 (평문)
    python server.py --port 9000
    # 터미널 2: 중계기 (9100번으로 받아서 9000번 서버로 그대로 전달)
    python sniffer.py --listen 9100 --target 9000
    # 터미널 3: 클라이언트는 서버가 아니라 '중계기'로 접속
    python client.py README.md --port 9100

→ 중계기 화면에 파일 이름과 파일 내용이 그대로 보입니다.

    # 같은 실험을 TLS로 (서버를 --tls 로 켜고, 클라이언트에 --tls --cafile server.crt)
    python client.py README.md --port 9100 --tls --cafile server.crt

→ 이번에는 알아볼 수 없는 바이트만 보입니다.
"""

import argparse
import socket
import threading


def printable(data: bytes) -> str:
    """UTF-8 글자(한글 포함)로 읽을 수 있는 것은 그대로, 나머지는 . 으로 표시"""
    text = data.decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() and ch != "�" else "." for ch in text)


def pump(src, dst, label, captured, show_chunks, show_bytes, lock):
    count = total = 0
    try:
        while data := src.recv(65536):
            total += len(data)
            count += 1
            with lock:
                captured.append(data)
            if show_chunks and count <= show_chunks:
                print(f"[{label}] {len(data):,}바이트: {printable(data[:show_bytes])!r}", flush=True)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        if show_chunks:
            print(f"[{label}] 연결 종료 (총 {total:,}바이트)", flush=True)


def handle(client_sock, target, captured, show_chunks, show_bytes, lock):
    try:
        server_sock = socket.create_connection(target)
    except OSError as e:
        print(f"[중계기] 서버에 연결 실패: {e}")
        client_sock.close()
        return
    t1 = threading.Thread(target=pump, args=(client_sock, server_sock, "클라이언트→서버",
                                              captured, show_chunks, show_bytes, lock))
    t2 = threading.Thread(target=pump, args=(server_sock, client_sock, "서버→클라이언트",
                                              captured, show_chunks, show_bytes, lock))
    t1.start(); t2.start()
    t1.join(); t2.join()
    client_sock.close()
    server_sock.close()


def start_sniffer(listen_port: int, target_port: int, target_host: str = "127.0.0.1",
                  show_chunks: int = 3, show_bytes: int = 120):
    """중계기를 백그라운드로 시작합니다. (listen 소켓, 도청한 바이트 목록)을 돌려줍니다.
    소켓을 close() 하면 멈춥니다. 테스트에서도 이 함수를 씁니다."""
    captured: list = []
    lock = threading.Lock()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port))
    srv.listen()

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, daemon=True,
                             args=(conn, (target_host, target_port), captured,
                                   show_chunks, show_bytes, lock)).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, captured


def main():
    parser = argparse.ArgumentParser(description="TTP 도청 실험용 중계기")
    parser.add_argument("--listen", type=int, default=9100, help="중계기가 받을 포트")
    parser.add_argument("--target", type=int, default=9000, help="전달할 서버 포트")
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--show-chunks", type=int, default=3, help="방향마다 앞쪽 몇 덩어리를 보여 줄지")
    parser.add_argument("--show-bytes", type=int, default=120, help="한 덩어리에서 몇 바이트를 보여 줄지")
    args = parser.parse_args()

    srv, _ = start_sniffer(args.listen, args.target, args.target_host,
                           args.show_chunks, args.show_bytes)
    print(f"중계기 대기 중: 127.0.0.1:{args.listen} → {args.target_host}:{args.target} (종료: Ctrl+C)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n중계기를 종료합니다.")
        srv.close()


if __name__ == "__main__":
    main()
