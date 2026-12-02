"""
RUDP 자동 테스트: python test_udp.py
나쁜 네트워크(손실·지연·순서 뒤바뀜·중복·변조·병목)에서도 파일이 정확히 도착하는지 확인합니다.
"""

import hashlib
import os
import random
import socket
import sys
import tempfile
import time

from harness import run_transfer
from netsim import ImpairedSocket
from rudp import (PktType, TransferError, decode, decode_offer, encode, encode_offer,
                  make_udp_socket, send_file)

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [통과] {name}")
    else:
        failed += 1
        print(f"  [실패] {name} {detail}")


def make_file(dirpath: str, name: str, size: int, seed: int = 0) -> str:
    path = os.path.join(dirpath, name)
    rnd = random.Random(seed)
    with open(path, "wb") as f:
        f.write(rnd.randbytes(size))
    return path


def sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def transfer_ok(src: str, out: str, **kw) -> tuple[bool, dict]:
    r = run_transfer(src, out, **kw)
    got = os.path.join(out, os.path.basename(src))
    same = r["ok"] and os.path.exists(got) and sha(got) == sha(src)
    return same, r


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="rudp_test_")
    src_dir = os.path.join(tmp, "src")
    os.makedirs(src_dir)

    print("1) 패킷 코덱")
    raw = encode(PktType.DATA, 7, 3, b"hello")
    p = decode(raw)
    check("encode → decode 왕복", p is not None and p.seq == 3 and p.sid == 7 and p.payload == b"hello")
    bad = bytearray(raw)
    bad[-1] ^= 1
    check("비트가 뒤집히면 버림(CRC)", decode(bytes(bad)) is None)
    check("쓰레기 데이터는 버림", decode(b"garbage") is None and decode(b"") is None)
    off = encode_offer(1234, b"\x01" * 32, 16, 1200, "a.bin")
    check("OFFER 왕복", decode_offer(off) is not None)

    print("2) 시뮬레이터")
    a = make_udp_socket("127.0.0.1", 0)
    b = make_udp_socket("127.0.0.1", 0)
    sim = ImpairedSocket(a, loss=0.5, seed=3)
    for _ in range(200):
        sim.sendto(b"x", b.getsockname())
    time.sleep(0.2)
    sim.close()
    b.close()
    check("손실 50%면 대략 절반이 사라짐", 60 < sim.stats["dropped_loss"] < 140, str(sim.stats))

    print("3) 깨끗한 네트워크")
    for size, name in [(0, "empty.bin"), (1, "one.bin"), (1200, "exact.bin"),
                       (2400, "exact2.bin"), (100_000, "mid.bin")]:
        src = make_file(src_dir, name, size, seed=size)
        out = os.path.join(tmp, "o_" + name)
        ok, r = transfer_ok(src, out, window=16)
        check(f"{size:,}바이트 파일", ok, r["message"])

    big = make_file(src_dir, "big.bin", 3_000_000, seed=9)

    print("4) Stop-and-Wait / 슬라이딩 윈도우")
    small = make_file(src_dir, "small.bin", 60_000, seed=5)
    ok, r = transfer_ok(small, os.path.join(tmp, "o_w1"), window=1)
    check("window=1 (Stop-and-Wait) 전송", ok, r["message"])
    ok, r = transfer_ok(big, os.path.join(tmp, "o_w64"), window=64)
    check("window=64 전송 (3MB)", ok, r["message"])

    print("5) 나쁜 네트워크")
    f = make_file(src_dir, "f.bin", 400_000, seed=11)
    ok, r = transfer_ok(f, os.path.join(tmp, "o_loss"), window=32,
                        sim={"loss": 0.1}, recv_sim={"loss": 0.1})
    check("양방향 손실 10%", ok, r["message"])
    check("  재전송이 실제로 일어남", r["stats"].retransmits > 0)
    ok, r = transfer_ok(f, os.path.join(tmp, "o_jit"), window=32,
                        sim={"delay": 0.01, "jitter": 0.03})
    check("지연 + 순서 뒤바뀜", ok, r["message"])
    ok, r = transfer_ok(f, os.path.join(tmp, "o_dup"), window=32, sim={"dup": 0.3},
                        recv_sim={"dup": 0.3})
    check("중복 패킷 30%", ok, r["message"])
    ok, r = transfer_ok(f, os.path.join(tmp, "o_cor"), window=32, sim={"corrupt": 0.1})
    check("비트 변조 10%", ok, r["message"])
    ok, r = transfer_ok(f, os.path.join(tmp, "o_all"), window=32,
                        sim={"loss": 0.05, "delay": 0.005, "jitter": 0.02, "dup": 0.1, "corrupt": 0.05},
                        recv_sim={"loss": 0.05, "jitter": 0.02, "dup": 0.1})
    check("전부 섞은 최악의 네트워크", ok, r["message"])

    print("6) 혼잡 제어")
    ok, r = transfer_ok(big, os.path.join(tmp, "o_cc"), window=256, cc=True,
                        sim={"rate": 2_000_000, "queue": 20, "delay": 0.005})
    check("병목 회선 + 혼잡 제어로 전송", ok, r["message"])
    check("  cwnd가 1보다 커짐", r["stats"].max_cwnd > 1)

    print("7) 오류 처리")
    s = make_udp_socket("127.0.0.1", 0)
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", 0))
    addr = dead.getsockname()
    t0 = time.monotonic()
    try:
        send_file(s, addr, small, handshake_tries=3, handshake_wait=0.2)
        raised = False
    except TransferError:
        raised = True
    check("수신자가 없으면 TransferError", raised and time.monotonic() - t0 < 5)
    s.close()
    dead.close()

    print(f"\n결과: {passed}개 통과, {failed}개 실패")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
