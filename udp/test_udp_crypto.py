"""
RUDP 암호화 테스트: python test_udp_crypto.py
네트워크 중간에서 모든 패킷을 복사해 보는 '도청자'가 내용을 알아볼 수 있는지 확인합니다.
"""

import hashlib
import os
import sys
import tempfile
import threading

from harness import run_transfer
from netsim import ImpairedSocket
from rudp import (PktType, TransferError, _xor_stream, decode, derive_key, enc_key, encode,
                  make_udp_socket, send_file, serve_one, session_key)

passed = failed = 0
SECRET = b"TOP-SECRET-PLAN: attack at dawn. "
FILENAME = "secret_plan.txt"


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [통과] {name}")
    else:
        failed += 1
        print(f"  [실패] {name} {detail}")


class Tap:
    """소켓을 감싸서 '내보내는 모든 패킷'을 기록하는 도청 장치"""

    def __init__(self, sock, log: list):
        self._sock, self._log = sock, log

    def sendto(self, data, addr):
        self._log.append(bytes(data))
        return self._sock.sendto(data, addr)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def transfer_with_tap(src: str, out: str, **opts):
    """송수신을 돌리면서 오간 모든 패킷을 모아 돌려줍니다."""
    password = opts.pop("password", None)
    encrypt = opts.pop("encrypt", False)
    r_enc = opts.pop("recv_encrypt", encrypt)
    r_fs = opts.pop("recv_fs", opts.get("fs", False))      # fs 는 송신자에게도 그대로 전달됨
    log: list = []
    rs, ss = make_udp_socket("127.0.0.1", 0), make_udp_socket("127.0.0.1", 0)
    addr = rs.getsockname()
    res: dict = {}
    t = threading.Thread(target=lambda: res.update(
        r=serve_one(Tap(rs, log), out, offer_timeout=6, idle_timeout=3, linger=0.2,
                    password=password, encrypt=r_enc, fs=r_fs)))
    t.start()
    try:
        ok, msg, _ = send_file(Tap(ss, log), addr, src, password=password, encrypt=encrypt, **opts)
    except TransferError as e:
        ok, msg = False, str(e)
    t.join(20)
    rs.close()
    ss.close()
    return ok, msg, log


def sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="rudp_crypto_")
    src = os.path.join(tmp, FILENAME)
    with open(src, "wb") as f:
        f.write(SECRET * 3000)                 # 약 100KB. 눈에 띄는 문장이 계속 반복됨

    print("1) 패킷 암호화")
    k = derive_key("pw")
    ks = session_key(k, b"A" * 16, b"B" * 16, 1)
    ek = enc_key(ks)
    plain = SECRET * 10
    raw = encode(PktType.DATA, 1, 0, plain, key=ks, enc=ek)
    check("암호화한 패킷에 원문이 보이지 않음", SECRET not in raw and b"TOP-SECRET" not in raw)
    check("올바른 키로 복호화됨", (p := decode(raw, ks, enc=ek)) is not None and p.payload == plain)
    check("같은 내용을 두 번 암호화해도 결과가 다름 (nonce)",
          encode(PktType.DATA, 1, 0, plain, key=ks, enc=ek) != raw)
    tampered = bytearray(raw)
    tampered[20] ^= 1
    check("암호문을 바꾸면 태그 검사에서 거부", decode(bytes(tampered), ks, enc=ek) is None)
    check("다른 세션의 암호화 키로는 읽히지 않음",
          decode(raw, ks, enc=enc_key(session_key(k, b"A" * 16, b"C" * 16, 1))) is None
          or decode(raw, ks, enc=enc_key(session_key(k, b"A" * 16, b"C" * 16, 1))).payload != plain)
    check("방향(송신/수신)이 다르면 같은 nonce여도 키스트림이 다름",
          _xor_stream(ek, b"S" + b"\0" * 8, plain) != _xor_stream(ek, b"R" + b"\0" * 8, plain))

    print("2) 실제 전송을 도청하기")
    ok, msg, log = transfer_with_tap(src, os.path.join(tmp, "plain"), password="pw", encrypt=False)
    seen = any(SECRET in p for p in log) and any(FILENAME.encode() in p for p in log)
    check("(대조군) 암호화를 끄면 도청자가 내용과 파일 이름을 봄", ok and seen, msg)

    out = os.path.join(tmp, "enc")
    ok, msg, log = transfer_with_tap(src, out, password="pw", encrypt=True)
    check("암호화 전송 성공, 파일 동일", ok and sha(os.path.join(out, FILENAME)) == sha(src), msg)
    check(f"도청자가 본 패킷 {len(log):,}개 중 원문이 하나도 없음",
          not any(b"TOP-SECRET" in p or b"attack at dawn" in p for p in log))
    check("파일 이름도 보이지 않음", not any(FILENAME.encode() in p or b"secret_plan" in p for p in log))

    print("3) 나쁜 네트워크에서의 암호화 전송")
    out = os.path.join(tmp, "bad")
    r = run_transfer(src, out, password="pw", recv_password="pw", encrypt=True, recv_encrypt=True,
                     window=32, sim={"loss": 0.08, "jitter": 0.02, "dup": 0.1, "corrupt": 0.05},
                     recv_sim={"loss": 0.08, "dup": 0.1})
    check("손실·중복·변조가 있어도 성공", r["ok"] and sha(os.path.join(out, FILENAME)) == sha(src), r["message"])

    print("4) 설정이 맞지 않을 때")
    ok, msg, _ = transfer_with_tap(src, os.path.join(tmp, "m1"), password="pw", encrypt=True,
                                   recv_encrypt=False, handshake_tries=3, handshake_wait=0.2)
    check("송신자만 암호화: 전송 안 됨", not ok and not os.path.exists(os.path.join(tmp, "m1", FILENAME)))
    ok, msg, _ = transfer_with_tap(src, os.path.join(tmp, "m2"), password="pw", encrypt=False,
                                   recv_encrypt=True, handshake_tries=3, handshake_wait=0.2)
    check("수신자만 암호화: 전송 안 됨", not ok and not os.path.exists(os.path.join(tmp, "m2", FILENAME)))
    try:
        send_file(make_udp_socket("127.0.0.1", 0), ("127.0.0.1", 9), src, encrypt=True)
        raised = False
    except ValueError:
        raised = True
    check("비밀번호 없이 암호화를 켜면 오류", raised)

    print(f"\n결과: {passed}개 통과, {failed}개 실패")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
