"""
RUDP 인증 테스트: python test_udp_auth.py
'비밀번호를 모르는 공격자'가 할 수 있는 일들이 실제로 막히는지 확인합니다.
"""

import hashlib
import os
import random
import struct
import sys
import tempfile
import zlib

from harness import run_transfer
from rudp import (HEADER, MAGIC, PktType, TransferError, decode, derive_key, encode,
                  session_key)

passed = failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [통과] {name}")
    else:
        failed += 1
        print(f"  [실패] {name} {detail}")


def sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="rudp_auth_")
    src = os.path.join(tmp, "data.bin")
    with open(src, "wb") as f:
        f.write(random.Random(4).randbytes(300_000))

    print("1) 패킷 태그 (HMAC)")
    k = derive_key("비밀번호")
    raw = encode(PktType.DATA, 5, 9, b"hello", key=k)
    check("올바른 키로 읽힘", (p := decode(raw, k)) is not None and p.payload == b"hello")
    check("다른 키로는 거부", decode(raw, derive_key("틀린비밀번호")) is None)
    check("키 없이 만든 패킷은 거부", decode(encode(PktType.DATA, 5, 9, b"hello"), k) is None)

    # 공격자가 페이로드를 바꾸고 CRC까지 다시 계산해서 붙이는 경우.
    # CRC는 '실수'를 잡는 용도라 누구나 다시 계산할 수 있습니다. 태그는 키가 있어야만 만들 수 있습니다.
    forged_payload = b"HACKED"
    crc = zlib.crc32(HEADER.pack(MAGIC, PktType.DATA, 5, 9, 0) + forged_payload)
    forged = HEADER.pack(MAGIC, PktType.DATA, 5, 9, crc) + forged_payload
    check("  (참고) 태그가 없으면 CRC만 맞춘 위조 패킷이 통과함",
          (q := decode(forged)) is not None and q.payload == b"HACKED")
    check("CRC를 맞춘 위조 패킷도 태그 때문에 거부", decode(forged + raw[-16:], k) is None)
    flipped = bytearray(raw)
    flipped[HEADER.size] ^= 1
    check("비트 하나 바뀐 패킷 거부", decode(bytes(flipped), k) is None)

    print("2) 세션 키")
    ka = session_key(k, b"A" * 16, b"B" * 16, 7)
    check("난수가 다르면 세션 키가 다름 (옛 세션의 패킷을 재생해도 통하지 않음)",
          ka != session_key(k, b"A" * 16, b"C" * 16, 7) and ka != session_key(k, b"X" * 16, b"B" * 16, 7))
    old = encode(PktType.DATA, 7, 0, b"old session", key=ka)
    new_key = session_key(k, b"A" * 16, b"C" * 16, 7)
    check("재생(replay)한 옛 패킷은 새 세션에서 거부", decode(old, new_key) is None)

    print("3) 전송")
    out = os.path.join(tmp, "ok")
    r = run_transfer(src, out, password="pw1", recv_password="pw1")
    check("같은 비밀번호면 성공", r["ok"] and sha(os.path.join(out, "data.bin")) == sha(src), r["message"])
    out = os.path.join(tmp, "bad_net")
    r = run_transfer(src, out, password="pw1", recv_password="pw1", window=32,
                     sim={"loss": 0.08, "jitter": 0.02, "dup": 0.1, "corrupt": 0.05},
                     recv_sim={"loss": 0.08, "dup": 0.1})
    check("손실·중복·변조가 있어도 성공", r["ok"] and sha(os.path.join(out, "data.bin")) == sha(src), r["message"])

    print("4) 비밀번호가 맞지 않을 때")
    for name, sp, rp in [("틀린 비밀번호", "pw1", "pw2"), ("송신자만 비밀번호", "pw1", None),
                         ("수신자만 비밀번호", None, "pw1")]:
        out = os.path.join(tmp, "x_" + name)
        try:
            run_transfer(src, out, password=sp, recv_password=rp, offer_timeout=3,
                         handshake_tries=3, handshake_wait=0.2)
            raised = False
        except TransferError:
            raised = True
        got = os.path.exists(os.path.join(out, "data.bin"))
        check(f"{name}: 전송 거부, 파일 생성 없음", raised and not got)

    print(f"\n결과: {passed}개 통과, {failed}개 실패")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
