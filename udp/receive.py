"""
RUDP 수신 프로그램: UDP로 오는 파일을 받아 저장합니다.

    python receive.py --port 9001 --out received_udp

시뮬레이터 옵션을 주면 '이 프로그램이 내보내는 ACK'가 나쁜 네트워크를 지나는 것처럼 만들 수 있습니다.
    python receive.py --loss 0.1 --delay-ms 20
"""

import argparse

from netsim import ImpairedSocket
from rudp import make_udp_socket, serve_one


def main() -> None:
    parser = argparse.ArgumentParser(description="RUDP 파일 수신 프로그램")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9001)
    parser.add_argument("--out", default="received_udp", help="저장할 폴더")
    sim = parser.add_argument_group("시뮬레이터 (이 프로그램이 보내는 ACK에 적용)")
    sim.add_argument("--loss", type=float, default=0.0, help="패킷 손실 확률 (0.05 = 5%%)")
    sim.add_argument("--delay-ms", type=float, default=0.0, help="편도 지연(밀리초)")
    sim.add_argument("--jitter-ms", type=float, default=0.0, help="지연의 무작위 흔들림(밀리초)")
    args = parser.parse_args()

    sock = make_udp_socket(args.host, args.port)
    if args.loss or args.delay_ms or args.jitter_ms:
        sock = ImpairedSocket(sock, loss=args.loss, delay=args.delay_ms / 1000,
                              jitter=args.jitter_ms / 1000)
        print(f"[시뮬레이터] ACK에 손실 {args.loss:.0%}, 지연 {args.delay_ms}ms, 흔들림 {args.jitter_ms}ms 적용")
    print(f"RUDP 수신 대기 중: UDP {args.host}:{args.port} → '{args.out}' 폴더 (종료: Ctrl+C)")
    try:
        while True:
            serve_one(sock, args.out, log=print)
    except KeyboardInterrupt:
        print("\n수신 프로그램을 종료합니다.")


if __name__ == "__main__":
    main()
