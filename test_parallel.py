"""
병렬 전송 테스트: python test_parallel.py
서버를 띄우고 구간 나누기, 병렬 업로드/다운로드, 잘못된 요청, 비밀번호·TLS 조합, 느린 회선에서의 속도를 확인합니다.
"""

import hashlib
import os
import socket
import subprocess
import sys
import tempfile
import time

import protocol
from protocol import (CHUNK_SIZE, MsgType, ProtocolError, decode_result, encode_finish, encode_part,
                      encode_rget, file_sha256, recv_msg, send_msg, split_ranges)
from slowlink import start_slowlink

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}
PORT, PW_PORT, TLS_PORT, SLOW_PORT = 9231, 9232, 9233, 9234
passed = failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [통과] {name}")
    else:
        failed += 1
        print(f"  [실패] {name} {detail}")


def start_server(port: int, out: str, *extra) -> subprocess.Popen:
    p = subprocess.Popen([sys.executable, "server.py", "--port", str(port), "--out", out, *extra],
                         cwd=HERE, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):                         # 포트가 열릴 때까지 기다림
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return p
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("서버가 시작되지 않음")


def client(*args, port=PORT, env=None):
    t0 = time.perf_counter()
    r = subprocess.run([sys.executable, "client.py", *args, "--port", str(port)], cwd=HERE,
                       env={**ENV, **(env or {})}, capture_output=True, text=True, encoding="utf-8",
                       stdin=subprocess.DEVNULL, timeout=120)
    return r.returncode, r.stdout + r.stderr, time.perf_counter() - t0


def sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def make_file(path: str, size: int, compressible: bool = False) -> str:
    with open(path, "wb") as f:
        f.write((b"hello parallel world " * (size // 21 + 1))[:size] if compressible else os.urandom(size))
    return path


def raw_conn(port):
    return socket.create_connection(("127.0.0.1", port), timeout=10)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="ttp_parallel_")
    recv = os.path.join(tmp, "recv")
    big = make_file(os.path.join(tmp, "big.bin"), 12_000_001)       # 일부러 나누어떨어지지 않는 크기

    print("1) 구간 나누기")
    ok = True
    for size in (1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 5 * CHUNK_SIZE + 7, 12_000_001):
        for n in (1, 2, 3, 7, 32):
            r = split_ranges(size, n)
            pos = 0
            for start, length in r:                 # 빈틈도 겹침도 없이 이어져야 함
                ok &= start == pos and length > 0
                ok &= start % CHUNK_SIZE == 0       # 경계는 조각 크기의 배수
                pos += length
            ok &= pos == size and len(r) <= max(n, 1)
    check("어떤 크기·개수에서도 빈틈·겹침 없이 파일 전체를 덮음", ok)
    check("파일이 작으면 구간 수를 줄임", len(split_ranges(300_000, 8)) == 2)
    check("빈 파일은 구간이 없음", split_ranges(0, 4) == [])

    print("2) 메시지 해석: 이상한 값 거부")
    sid, dig = os.urandom(16), b"\0" * 32
    good = encode_part(sid, 1000, dig, 0, 500, "a.bin")
    check("정상 PART", protocol.decode_part(good)[3:5] == (0, 500))
    for label, payload in [("구간이 파일 밖", encode_part(sid, 1000, dig, 600, 500, "a.bin")),
                           ("길이 0", encode_part(sid, 1000, dig, 0, 0, "a.bin")),
                           ("너무 짧음", b"short")]:
        try:
            protocol.decode_part(payload)
            rejected = False
        except ProtocolError:
            rejected = True
        check(f"PART 거부: {label}", rejected)

    server = start_server(PORT, recv)
    procs = [server]
    try:
        print("3) 병렬 업로드")
        rc, out, _ = client(big, "--parallel", "4")
        check("4개 연결로 업로드, 원본과 동일", rc == 0 and sha(os.path.join(recv, "big.bin")) == sha(big), out[-200:])
        check("  .part 가 남지 않음", not os.path.exists(os.path.join(recv, "big.bin.part")))
        odd = make_file(os.path.join(tmp, "odd.bin"), 5_000_003)
        rc, out, _ = client(odd, "--parallel", "7")
        check("7개 연결 (나누어떨어지지 않는 크기)", rc == 0 and sha(os.path.join(recv, "odd.bin")) == sha(odd), out[-200:])
        small = make_file(os.path.join(tmp, "small.bin"), 1000)
        rc, out, _ = client(small, "--parallel", "8")
        check("작은 파일은 연결 1개로 알아서 처리", rc == 0 and "연결 1개" in out
              and sha(os.path.join(recv, "small.bin")) == sha(small), out[-200:])
        comp = make_file(os.path.join(tmp, "comp.txt"), 3_000_000, compressible=True)
        rc, out, _ = client(comp, "--parallel", "3", "--compress")
        check("압축과 함께 병렬 업로드", rc == 0 and sha(os.path.join(recv, "comp.txt")) == sha(comp), out[-200:])
        rc, out, _ = client(big, "--parallel", "4", "--corrupt")
        bad_name = os.path.join(recv, "big.bin")
        # 손상된 구간이 섞이면 FINISH 의 전체 SHA-256 검사에서 걸려야 함 (이전 성공본은 덮어쓰이지 않음)
        check("손상된 구간이 섞이면 전체 해시 검사에서 실패", rc != 0 and "SHA-256" in out, out[-200:])
        check("  손상된 .part 는 삭제됨", not os.path.exists(bad_name + ".part"))
        check("  (이전의 정상 파일은 그대로)", sha(bad_name) == sha(big))

        print("4) 병렬 다운로드")
        dl = os.path.join(tmp, "dl")
        rc, out, _ = client("big.bin", "--get", "--parallel", "4", "--out", dl)
        check("4개 연결로 다운로드, 원본과 동일", rc == 0 and sha(os.path.join(dl, "big.bin")) == sha(big), out[-200:])
        check("  .part 가 남지 않음", not os.path.exists(os.path.join(dl, "big.bin.part")))
        rc, out, _ = client("nothing.bin", "--get", "--parallel", "4", "--out", dl)
        check("없는 파일은 거부", rc != 0 and "없습니다" in out, out[-200:])

        print("5) 서버 쪽 방어 (잘못된 요청)")
        # 구간을 일부만 보내고 FINISH 하면 거부하고, 모자란 구간을 마저 보내면 성공해야 함
        half = make_file(os.path.join(tmp, "half.bin"), 2 * CHUNK_SIZE)
        data, digest = open(half, "rb").read(), file_sha256(half)
        sid = os.urandom(16)

        def send_part(s, e, who=None, size=2 * CHUNK_SIZE, dg=None):
            c = raw_conn(PORT)
            send_msg(c, MsgType.PART, encode_part(who or sid, size, dg or digest, s, e - s, "half.bin"))
            mt, payload = recv_msg(c)
            if mt != MsgType.ACCEPT:
                return mt, payload
            for i in range(s, e, CHUNK_SIZE):
                send_msg(c, MsgType.DATA, data[i:min(i + CHUNK_SIZE, e)])
            send_msg(c, MsgType.END)
            res = recv_msg(c)
            c.close()
            return res

        def finish(who=None):
            c = raw_conn(PORT)
            send_msg(c, MsgType.FINISH, encode_finish(who or sid))
            ok, msg = decode_result(recv_msg(c)[1])
            c.close()
            return ok, msg

        send_part(0, CHUNK_SIZE)
        ok, msg = finish()
        check("구간이 모자라면 FINISH 거부", not ok and "부족" in msg and not os.path.exists(os.path.join(recv, "half.bin")), msg)
        send_part(CHUNK_SIZE, 2 * CHUNK_SIZE)
        ok, msg = finish()
        check("모자란 구간을 채우면 FINISH 성공", ok and sha(os.path.join(recv, "half.bin")) == sha(half), msg)
        check("끝난 세션으로 다시 FINISH 하면 거부", not finish()[0])
        check("모르는 세션 ID 로 FINISH 하면 거부", not finish(os.urandom(16))[0])

        sid2 = os.urandom(16)
        send_part(0, CHUNK_SIZE, who=sid2)
        mt, _ = send_part(CHUNK_SIZE, 2 * CHUNK_SIZE, who=sid2, dg=b"\x01" * 32)
        check("같은 세션 ID 에 다른 파일 정보가 오면 거부", mt == MsgType.ERROR)

        c = raw_conn(PORT)
        send_msg(c, MsgType.RGET, encode_rget(10, 10**12, "big.bin"))
        check("범위를 벗어난 RGET 은 ERROR", recv_msg(c)[0] == MsgType.ERROR)
        c.close()
        c = raw_conn(PORT)
        send_msg(c, MsgType.RGET, encode_rget(0, 5, "../big.bin"))       # 경로 침입은 이름만 남김
        mt, payload = recv_msg(c)
        check("RGET 경로 침입 시도는 이름만 남김", mt in (MsgType.OFFER, MsgType.ERROR))
        c.close()
        c = raw_conn(PORT)
        send_msg(c, MsgType.PART, encode_part(os.urandom(16), 100, dig, 0, 100, "evil.bin"))
        recv_msg(c)                                                           # ACCEPT
        send_msg(c, MsgType.DATA, b"x" * 101)                               # 선언한 구간(100)보다 많이
        mt, payload = recv_msg(c)
        check("선언한 구간보다 많이 보내면 거부", mt == MsgType.ERROR, str(mt))
        c.close()

        print("6) 비밀번호 서버")
        pw_dir = os.path.join(tmp, "pw")
        procs.append(start_server(PW_PORT, pw_dir, "--password", "s3cret"))
        f = make_file(os.path.join(tmp, "pw.bin"), 4_000_000)
        rc, out, _ = client(f, "--parallel", "4", port=PW_PORT, env={"TTP_PASSWORD": "s3cret"})
        check("연결마다 인증하며 병렬 업로드", rc == 0 and sha(os.path.join(pw_dir, "pw.bin")) == sha(f), out[-200:])
        rc, out, _ = client("pw.bin", "--get", "--parallel", "4", "--out", os.path.join(tmp, "pwdl"),
                            port=PW_PORT, env={"TTP_PASSWORD": "s3cret"})
        check("병렬 다운로드도 인증", rc == 0 and sha(os.path.join(tmp, "pwdl", "pw.bin")) == sha(f), out[-200:])
        rc, out, _ = client(f, "--parallel", "4", port=PW_PORT, env={"TTP_PASSWORD": "wrong"})
        check("틀린 비밀번호는 거부", rc != 0)

        print("7) TLS")
        from make_cert import make_cert
        crt, key = make_cert(os.path.join(tmp, "certs"))
        tls_dir = os.path.join(tmp, "tls")
        procs.append(start_server(TLS_PORT, tls_dir, "--tls", "--cert", crt, "--key", key))
        rc, out, _ = client(big, "--parallel", "4", "--tls", "--cafile", crt, port=TLS_PORT)
        check("TLS + 병렬 업로드", rc == 0 and sha(os.path.join(tls_dir, "big.bin")) == sha(big), out[-200:])
        rc, out, _ = client("big.bin", "--get", "--parallel", "4", "--tls", "--cafile", crt,
                            "--out", os.path.join(tmp, "tlsdl"), port=TLS_PORT)
        check("TLS + 병렬 다운로드", rc == 0 and sha(os.path.join(tmp, "tlsdl", "big.bin")) == sha(big), out[-200:])

        print("8) 먼 곳을 흉내 낸 회선에서의 속도")
        link = start_slowlink(SLOW_PORT, PORT, delay_ms=15, window_kb=32)
        f3 = make_file(os.path.join(tmp, "slow.bin"), 3_000_000)
        rc1, _, t1 = client(f3, port=SLOW_PORT)
        rc4, _, t4 = client(f3, "--parallel", "4", port=SLOW_PORT)
        print(f"    연결 1개 {t1:.2f}초, 연결 4개 {t4:.2f}초")
        check("연결 4개가 1개보다 확실히 빠름 (60% 미만)", rc1 == 0 and rc4 == 0 and t4 < t1 * 0.6, f"{t1:.2f} vs {t4:.2f}")
        check("  결과 파일이 원본과 같음", sha(os.path.join(recv, "slow.bin")) == sha(f3))
        link.close()
        t1_local = client(f3)[2]
        t4_local = client(f3, "--parallel", "4")[2]
        print(f"    (같은 컴퓨터) 연결 1개 {t1_local:.2f}초, 연결 4개 {t4_local:.2f}초")
    finally:
        for p in procs:
            p.terminate()

    print(f"\n결과: {passed}개 통과, {failed}개 실패")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
