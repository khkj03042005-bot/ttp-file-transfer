"""
UDP 도청 실험용 중계기: 송신자와 수신자 사이에 끼어서 지나가는 패킷을 구경합니다.
(TTP의 sniffer.py 의 UDP 버전. 실제 도청도 이렇게 '길목에서 복사해 보는' 것입니다.)

    터미널 1:  python receive.py --port 9002 --out received_udp
    터미널 2:  python peek.py --listen 9100 --target 9002
    터미널 3:  python send.py 파일 --port 9100

peek.py 가 받은 패킷을 그대로 전달하면서, 앞쪽 몇 개의 내용을 화면에 보여 줍니다.
암호화를 껐을 때와 켰을 때(--encrypt) 화면에 보이는 내용이 어떻게 다른지 비교해 보세요.
"""

import argparse
import socket
import threading

from rudp import HEADER_SIZE, PktType


def preview(data: bytes, n: int) -> str:
    body = data[HEADER_SIZE:HEADER_SIZE + n]
    text = body.decode("utf-8", "replace")      # 한글도 읽히게 (암호문은 어차피 알아볼 수 없는 글자가 됨)
    return "".join(c if c.isprintable() and c != "�" else "." for c in text)


def main() -> None:
    parser = argparse.ArgumentParser(description="RUDP 도청 실험용 중계기")
    parser.add_argument("--listen", type=int, default=9100, help="송신자가 보낼 포트")
    parser.add_argument("--target", type=int, default=9002, help="진짜 수신자 포트")
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--show", type=int, default=3, help="종류별로 앞의 몇 개를 보여 줄지")
    parser.add_argument("--bytes", type=int, default=70, help="한 패킷에서 몇 바이트를 보여 줄지")
    args = parser.parse_args()

    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)    # 송신자 쪽
    front.bind(("127.0.0.1", args.listen))
    back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)     # 수신자 쪽
    back.bind(("127.0.0.1", 0))        # 아무 빈 포트에 묶어 둠 (Windows는 묶지 않고 recvfrom 하면 오류)
    target = (args.target_host, args.target)
    sender: list = [None]
    shown: dict = {}
    names = {int(t): t.name for t in PktType}

    def show(direction: str, data: bytes) -> None:
        ptype = data[2] if len(data) > 2 else 0
        name = names.get(ptype, "?")
        shown[name] = shown.get(name, 0) + 1
        if shown[name] <= args.show:
            print(f"{direction} {name:<8}{len(data):>5}바이트  내용: {preview(data, args.bytes)!r}", flush=True)

    def to_target() -> None:
        while True:
            data, addr = front.recvfrom(4096)
            sender[0] = addr
            show("송신자→수신자", data)
            back.sendto(data, target)

    def to_sender() -> None:
        while True:
            data, _ = back.recvfrom(4096)
            show("수신자→송신자", data)
            if sender[0]:
                front.sendto(data, sender[0])

    for fn in (to_target, to_sender):
        threading.Thread(target=fn, daemon=True).start()
    print(f"중계기 대기 중: UDP 127.0.0.1:{args.listen} → {args.target_host}:{args.target} (종료: Ctrl+C)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n중계기를 종료합니다.")


if __name__ == "__main__":
    main()
