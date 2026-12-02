"""
RUDP 전방 비밀성 테스트: python test_udp_fs.py
"오늘 패킷을 전부 저장해 두고 나중에 비밀번호를 알아내면 풀 수 있는가?"를 같은 공격으로 두 방식에 시험합니다.
"""

import hashlib
import os
import random
import secrets
import sys
import tempfile
import threading
import time

from forensics import recover
from rudp import (DH_BYTES, DH_G, DH_P, DH_Q, HEADER, HEADER_SIZE, PktType, TransferError, _recv,
                  decode, derive_key, dh_generate, dh_shared, encode, make_udp_socket, send_file,
                  serve_one)
from test_udp_crypto import transfer_with_tap

PASSWORD = "correct-horse-battery-staple"
SECRET = ("비밀 계획: 새벽에 공격한다. " * 4000).encode("utf-8")
FILENAME = "plan.txt"
passed = failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [통과] {name}")
    else:
        failed += 1
        print(f"  [실패] {name} {detail}")


def is_prime(n: int, rounds: int = 30) -> bool:
    """Miller-Rabin 소수 판정"""
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


class Mangle:
    """소켓을 감싸서 HELLO_ACK 의 공개값 B를 바꿔치기하는 '중간자' (태그는 못 고치므로 들통나야 함)"""

    def __init__(self, sock):
        self._sock = sock

    def sendto(self, data, addr):
        if len(data) > HEADER_SIZE + 20 and data[2] == PktType.HELLO_ACK:
            data = bytearray(data)
            data[HEADER_SIZE + 40] ^= 0x01
            data = bytes(data)
        return self._sock.sendto(data, addr)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def hello_publics(packets):
    return [p[HEADER_SIZE + 16:HEADER_SIZE + 16 + DH_BYTES] for p in packets
            if len(p) > HEADER_SIZE + 16 + DH_BYTES and p[2] == PktType.HELLO]


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="rudp_fs_")
    src = os.path.join(tmp, FILENAME)
    open(src, "wb").write(SECRET)

    print("1) Diffie-Hellman 기초")
    check("p 는 소수이고 (p-1)/2 도 소수 (안전 소수)", is_prime(DH_P) and is_prime(DH_Q))
    check("g=2 가 위수 q 인 부분군의 원소", pow(DH_G, DH_Q, DH_P) == 1)
    a, A = dh_generate()
    b, B = dh_generate()
    check("양쪽이 계산한 공유 비밀이 같음", dh_shared(B, a) == dh_shared(A, b))
    check("전송마다 공개값이 다름 (임시 키)", dh_generate()[1] != dh_generate()[1])
    t = time.perf_counter()
    for _ in range(5):
        x, X = dh_generate()
        dh_shared(B, x)
    per = (time.perf_counter() - t) / 5
    check(f"한쪽 계산 비용이 작음 ({per * 1000:.0f}ms)", per < 0.5)

    print("2) 상대가 보낸 공개값 검사")
    non_member = next(y for y in range(2, 100) if pow(y, DH_Q, DH_P) != 1)
    bad_values = {"0": 0, "1": 1, "p-1": DH_P - 1, "p": DH_P, "p+1": DH_P + 1,
                  "부분군 밖의 값": non_member}
    for label, v in bad_values.items():
        try:
            dh_shared(v.to_bytes(DH_BYTES, "big"), a)
            rejected = False
        except ValueError:
            rejected = True
        check(f"공개값 {label} 거부", rejected)
    try:
        dh_shared(b"short", a)
        rejected = False
    except ValueError:
        rejected = True
    check("크기가 틀린 공개값 거부", rejected)

    print("3) 핵심 공격: 패킷을 전부 저장해 두고, 나중에 비밀번호를 알아냄")
    ok, msg, packets = transfer_with_tap(src, os.path.join(tmp, "no_fs"), password=PASSWORD, encrypt=True)
    check("(대조군) 전방 비밀성 없음: 전송 성공", ok, msg)
    check("(대조군) 비밀번호를 알아내면 저장해 둔 패킷에서 파일이 복원됨 ← 문제", recover(packets, PASSWORD) == SECRET)
    check("(대조군) 틀린 비밀번호로는 복원 안 됨", recover(packets, "wrong-password") is None)

    out = os.path.join(tmp, "fs")
    ok, msg, packets_fs = transfer_with_tap(src, out, password=PASSWORD, encrypt=True, fs=True)
    check("전방 비밀성 전송 성공, 파일 동일",
          ok and open(os.path.join(out, FILENAME), "rb").read() == SECRET, msg)
    check(f"같은 공격(저장한 패킷 {len(packets_fs)}개 + 비밀번호)이 실패함", recover(packets_fs, PASSWORD) is None)
    check("저장한 패킷에 평문과 파일 이름이 없음",
          not any(b"attack" in p or "비밀 계획".encode() in p or FILENAME.encode() in p for p in packets_fs))
    _, _, packets_fs2 = transfer_with_tap(src, os.path.join(tmp, "fs2"), password=PASSWORD, encrypt=True, fs=True)
    check("같은 파일, 같은 비밀번호여도 전송마다 공개값이 다름",
          hello_publics(packets_fs) and hello_publics(packets_fs)[0] != hello_publics(packets_fs2)[0])

    # 보호의 근원이 '임시 비밀 a 를 버리는 것'임을 확인: 만약 공격자가 a 까지 손에 넣었다면 풀립니다.
    import rudp
    from forensics import _parse
    leaked: list = []
    real_generate = rudp.dh_generate

    def spying_generate():
        a_secret, pub = real_generate()
        leaked.append(a_secret)             # '실행 중인 컴퓨터의 메모리를 훔쳐본' 공격자를 흉내 냄
        return a_secret, pub

    rudp.dh_generate = spying_generate
    try:
        _, _, packets_leak = transfer_with_tap(src, os.path.join(tmp, "leak"), password=PASSWORD,
                                               encrypt=True, fs=True)
    finally:
        rudp.dh_generate = real_generate
    f = _parse(packets_leak)
    a_secret = next(x for x in leaked if pow(DH_G, x, DH_P).to_bytes(DH_BYTES, "big") == f["A"])
    key = rudp.fs_session_key(derive_key(PASSWORD), dh_shared(f["B"], a_secret), f["ns"], f["nr"],
                              f["A"], f["B"], f["sid"])
    chunks = {}
    for raw in packets_leak:
        pkt = decode(raw, key, enc=rudp.enc_key(key))
        if pkt is not None and pkt.type == PktType.DATA:
            chunks[pkt.seq] = pkt.payload
    check("(참고) 임시 비밀 a 까지 유출됐다면 풀림 → a 를 버리는 것이 보호의 핵심",
          b"".join(chunks[i] for i in sorted(chunks)) == SECRET)
    check("  그러나 비밀번호만으로는 풀리지 않음", recover(packets_leak, PASSWORD) is None)

    print("4) 나쁜 네트워크에서의 전방 비밀성 전송")
    from harness import run_transfer
    r = run_transfer(src, os.path.join(tmp, "bad2"), password=PASSWORD, recv_password=PASSWORD,
                     encrypt=True, recv_encrypt=True, fs=True, recv_fs=True, window=32,
                     sim={"loss": 0.1, "jitter": 0.02, "dup": 0.1, "corrupt": 0.05},
                     recv_sim={"loss": 0.1, "dup": 0.1})
    got = os.path.join(tmp, "bad2", FILENAME)
    check("양방향 손실 10%·중복·변조에서도 성공 (HELLO 재전송 포함)",
          r["ok"] and os.path.exists(got) and open(got, "rb").read() == SECRET, r["message"])

    print("5) 능동 공격자")
    rs = make_udp_socket("127.0.0.1", 0)
    addr = rs.getsockname()
    res: dict = {}
    t = threading.Thread(target=lambda: res.update(r=serve_one(
        rs, os.path.join(tmp, "evil"), offer_timeout=10, idle_timeout=3, linger=0.2,
        password=PASSWORD, encrypt=True, fs=True)))
    t.start()
    evil = make_udp_socket("127.0.0.1", 0)
    _, evil_pub = dh_generate()
    evil.sendto(encode(PktType.HELLO, 77, 0, os.urandom(16) + evil_pub, key=derive_key("guess")), addr)
    check("비밀번호를 모르는 공격자의 HELLO 에는 답하지 않음", _recv(evil, 0.8) is None)
    evil.sendto(encode(PktType.HELLO, 78, 0, os.urandom(16) + evil_pub), addr)       # 태그 자체가 없는 HELLO
    check("태그 없는 HELLO 에도 답하지 않음", _recv(evil, 0.5) is None)
    s = make_udp_socket("127.0.0.1", 0)
    ok, msg, _ = send_file(s, addr, src, password=PASSWORD, encrypt=True, fs=True)
    t.join(15)
    check("공격자가 먼저 두드려도 진짜 전송은 정상 처리됨", ok and res.get("r") and res["r"][1], msg)
    evil.close()
    s.close()
    rs.close()

    rs = make_udp_socket("127.0.0.1", 0)
    res = {}
    t = threading.Thread(target=lambda: res.update(r=serve_one(
        Mangle(rs), os.path.join(tmp, "mitm"), offer_timeout=4, idle_timeout=2, linger=0.1,
        password=PASSWORD, encrypt=True, fs=True)))
    t.start()
    s = make_udp_socket("127.0.0.1", 0)
    try:
        send_file(s, rs.getsockname(), src, password=PASSWORD, encrypt=True, fs=True,
                  handshake_tries=3, handshake_wait=0.2)
        raised = False
    except TransferError:
        raised = True
    t.join(10)
    check("중간자가 공개값 B를 바꿔치기하면 송신자가 거부 (태그가 안 맞음)", raised)
    check("  결과 파일도 만들어지지 않음", not os.path.exists(os.path.join(tmp, "mitm", FILENAME)))
    s.close()
    rs.close()

    print("6) 설정이 맞지 않을 때")
    for label, kw in [("송신자만 --fs", dict(fs=True, recv_fs=False)),
                      ("수신자만 --fs", dict(fs=False, recv_fs=True))]:
        ok, msg, _ = transfer_with_tap(src, os.path.join(tmp, "mm_" + label), password=PASSWORD, encrypt=True,
                                       handshake_tries=3, handshake_wait=0.2, **kw)
        check(f"{label}: 전송 안 됨", not ok and not os.path.exists(os.path.join(tmp, "mm_" + label, FILENAME)))
    for label, call in [("send_file", lambda: send_file(make_udp_socket("127.0.0.1", 0), ("127.0.0.1", 9), src,
                                                         password=PASSWORD, fs=True)),
                        ("serve_one", lambda: serve_one(make_udp_socket("127.0.0.1", 0), tmp, password=PASSWORD,
                                                         fs=True, offer_timeout=0.1))]:
        try:
            call()
            raised = False
        except ValueError:
            raised = True
        check(f"{label}: 암호화 없이 --fs 를 켜면 오류", raised)

    print(f"\n결과: {passed}개 통과, {failed}개 실패")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
