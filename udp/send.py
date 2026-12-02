"""
RUDP 송신 프로그램: UDP로 파일을 보냅니다.

    python send.py 보낼파일.zip --host 127.0.0.1 --port 9001

실험 옵션:
    --window 1          Stop-and-Wait (하나 보내고 ACK를 기다림). 느립니다!
    --window 64         슬라이딩 윈도우 (64개까지 ACK 없이 연속 전송)
    --cc                혼잡 제어 (윈도우를 1에서 시작해 눈치껏 키움)
    --loss 0.05         보내는 패킷의 5%를 일부러 잃어버림
    --delay-ms 20       편도 20ms 지연 (왕복 40ms)
    --rate 1000000      병목 회선 1MB/s (--queue 로 줄 길이 지정)
"""

import argparse
import os
import sys
import time

from netsim import ImpairedSocket
from rudp import TransferError, make_udp_socket, send_file


def main() -> int:
    parser = argparse.ArgumentParser(description="RUDP 파일 송신 프로그램")
    parser.add_argument("file")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9001)
    parser.add_argument("--window", type=int, default=32, help="슬라이딩 윈도우 크기(패킷 수). 1이면 Stop-and-Wait")
    parser.add_argument("--cc", action="store_true", help="혼잡 제어 사용")
    parser.add_argument("--psize", type=int, default=1200, help="조각 크기(바이트)")
    parser.add_argument("--password", default=os.environ.get("RUDP_PASSWORD"),
                        help="비밀번호 (환경변수 RUDP_PASSWORD 권장). 수신 쪽과 같아야 함")
    parser.add_argument("--encrypt", action="store_true",
                        help="내용을 암호화해서 보냄 (비밀번호 필요, 수신 쪽도 --encrypt 여야 함)")
    parser.add_argument("--fs", action="store_true",
                        help="전방 비밀성: 전송마다 임시 키를 교환 (--encrypt 필요, 수신 쪽도 --fs 여야 함)")
    sim = parser.add_argument_group("시뮬레이터 (이 프로그램이 보내는 패킷에 적용)")
    sim.add_argument("--loss", type=float, default=0.0, help="패킷 손실 확률 (0.05 = 5%%)")
    sim.add_argument("--delay-ms", type=float, default=0.0, help="편도 지연(밀리초)")
    sim.add_argument("--jitter-ms", type=float, default=0.0, help="지연의 무작위 흔들림(밀리초) → 순서 뒤바뀜")
    sim.add_argument("--dup", type=float, default=0.0, help="패킷이 두 번 도착할 확률")
    sim.add_argument("--corrupt", type=float, default=0.0, help="패킷 비트가 뒤집힐 확률")
    sim.add_argument("--rate", type=float, default=0, help="병목 속도(바이트/초). 0이면 무제한")
    sim.add_argument("--queue", type=int, default=50, help="병목 앞 대기 줄 길이(패킷 수)")
    args = parser.parse_args()
    if args.encrypt and not args.password:
        parser.error("--encrypt 에는 비밀번호가 필요합니다 (--password 또는 환경변수 RUDP_PASSWORD)")
    if args.fs and not args.encrypt:
        parser.error("--fs 는 --encrypt 와 함께 써야 합니다 (암호화가 없으면 지킬 비밀이 없음)")

    sock = make_udp_socket("0.0.0.0", 0)
    impaired = any([args.loss, args.delay_ms, args.jitter_ms, args.dup, args.corrupt, args.rate])
    if impaired:
        sock = ImpairedSocket(sock, loss=args.loss, delay=args.delay_ms / 1000,
                              jitter=args.jitter_ms / 1000, dup=args.dup, corrupt=args.corrupt,
                              rate=args.rate, queue=args.queue)

    size = os.path.getsize(args.file)
    last = [0.0]

    def progress(done: int) -> None:
        now = time.monotonic()
        if now - last[0] >= 0.2 or done >= size:
            last[0] = now
            print(f"\r진행 {done:,}/{size:,} ({done * 100 // max(size, 1)}%)", end="", flush=True)

    mode = ("Stop-and-Wait" if args.window == 1 else f"슬라이딩 윈도우 {args.window}") + \
           (" + 혼잡 제어" if args.cc else "") + (" + 비밀번호 인증" if args.password else "") + \
           (" + 암호화" if args.encrypt else "") + (" + 전방 비밀성" if args.fs else "")
    print(f"{args.file} ({size:,}바이트) → UDP {args.host}:{args.port}  [{mode}]")
    try:
        ok, message, st = send_file(sock, (args.host, args.port), args.file, window=args.window,
                                    cc=args.cc, psize=args.psize, progress=progress,
                                    password=args.password, encrypt=args.encrypt,
                                    fs=args.fs)
    except TransferError as e:
        print(f"\n[오류] {e}")
        return 1
    finally:
        if impaired:
            stats = sock.stats
            sock.close()
    print()
    print(f"{'성공' if ok else '실패'}: {message}")
    print(f"걸린 시간 {st.elapsed:.2f}초, 속도 {st.goodput_mbs:.2f} MB/s")
    print(f"조각 {st.packets:,}개, DATA 전송 {st.data_sent:,}번 (재전송 {st.retransmits:,}번 = {st.retransmit_pct:.1f}%), "
          f"시간 초과 {st.timeouts}번")
    if st.srtt is not None:
        print(f"측정한 RTT {st.srtt * 1000:.1f}ms, 현재 RTO {st.rto * 1000:.0f}ms")
    if args.cc:
        print(f"혼잡 윈도우(cwnd) 최대 {st.max_cwnd:.1f}개")
    if impaired:
        print(f"시뮬레이터가 잃어버린 패킷: 무작위 {stats['dropped_loss']}개, 병목 줄 넘침 {stats['dropped_queue']}개")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
