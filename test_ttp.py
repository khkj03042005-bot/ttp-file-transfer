"""
자동 테스트: 서버를 띄우고 업로드와 다운로드의 중단, 이어받기, 손상 검출을 확인합니다.

    python test_ttp.py
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

PORT = 9123
HERE = os.path.dirname(os.path.abspath(__file__))
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


LAST_STDOUT = ""
LAST_STDERR = ""


def client(*args, port=PORT, env=None):
    global LAST_STDOUT, LAST_STDERR
    r = subprocess.run([sys.executable, "client.py", *args, "--port", str(port)],
                       cwd=HERE, env={**ENV, **(env or {})}, capture_output=True, text=True,
                       encoding="utf-8", stdin=subprocess.DEVNULL)
    LAST_STDOUT = r.stdout
    LAST_STDERR = r.stderr
    last = [l for l in r.stdout.replace("\r", "\n").splitlines() if l.strip()][-2:]
    print("   ", " / ".join(last), r.stderr.strip())
    return r.returncode


def same(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()


def main():
    tmp = tempfile.mkdtemp()
    src = os.path.join(tmp, "test.bin")
    recv = os.path.join(tmp, "recv")
    with open(src, "wb") as f:
        f.write(os.urandom(50 * 1024 * 1024))  # 50MB 무작위 파일

    server = subprocess.Popen([sys.executable, "server.py", "--port", str(PORT), "--out", recv],
                              cwd=HERE, env=ENV)
    time.sleep(1.5)
    server2 = server3 = server4 = None
    try:
        print("① [업로드] 10MB만 보내고 끊기")
        client(src, "--stop-after", "10000000")
        time.sleep(0.3)
        part = os.path.getsize(os.path.join(recv, "test.bin.part"))
        print(f"    서버에 남은 .part 크기: {part:,}")

        print("② [업로드] 다시 보내기 (이어받기)")
        assert client(src) == 0
        assert same(src, os.path.join(recv, "test.bin"))
        print("    원본과 수신 파일이 완전히 같음 ✔")

        print("③ [업로드] 일부러 손상된 데이터 보내기")
        bad = os.path.join(tmp, "bad.bin")
        with open(src, "rb") as a, open(bad, "wb") as b:
            b.write(a.read())
        assert client(bad, "--corrupt") != 0
        assert not os.path.exists(os.path.join(recv, "bad.bin"))
        print("    손상 검출 후 저장 거부 ✔")

        print("④ [다운로드] 서버의 test.bin 통째로 받기")
        dl = os.path.join(tmp, "dl")
        assert client("test.bin", "--get", "--out", dl) == 0
        assert same(src, os.path.join(dl, "test.bin"))
        print("    받은 파일이 원본과 완전히 같음 ✔")

        print("⑤ [다운로드] 10MB만 받고 끊은 뒤 이어받기")
        dl2 = os.path.join(tmp, "dl2")
        client("test.bin", "--get", "--out", dl2, "--stop-after", "10000000")
        part = os.path.getsize(os.path.join(dl2, "test.bin.part"))
        print(f"    클라이언트에 남은 .part 크기: {part:,}")
        assert 10_000_000 <= part < 50 * 1024 * 1024
        assert client("test.bin", "--get", "--out", dl2) == 0
        assert same(src, os.path.join(dl2, "test.bin"))
        print("    이어받은 파일이 원본과 완전히 같음 ✔")

        print("⑥ [다운로드] 엉터리 .part 위에 이어받으면 해시로 검출")
        dl3 = os.path.join(tmp, "dl3")
        os.makedirs(dl3)
        with open(os.path.join(dl3, "test.bin.part"), "wb") as f:
            f.write(b"garbage" * 100000)
        assert client("test.bin", "--get", "--out", dl3) != 0
        assert not os.path.exists(os.path.join(dl3, "test.bin"))
        assert not os.path.exists(os.path.join(dl3, "test.bin.part"))
        print("    손상 검출 후 저장 거부, .part 삭제 ✔")

        print("⑦ [다운로드] 서버에 없는 파일 요청")
        assert client("nothing.bin", "--get", "--out", dl3) != 0
        print("    ERROR 응답 확인 ✔")

        print("⑧ [다운로드] 경로 침입 시도 ('../')")
        assert client("../test.bin", "--get", "--out", os.path.join(tmp, "dl4")) in (0, 1)
        assert not os.path.exists(os.path.join(tmp, "test.bin.part"))
        print("    이름에서 경로가 제거됨 ✔")
        print("⑨ [목록] 서버의 파일 목록 보기 (.part, 하위 폴더는 숨겨져야 함)")
        with open(os.path.join(recv, "한글이름.txt"), "wb") as f:
            f.write(b"hello")
        with open(os.path.join(recv, "unfinished.bin.part"), "wb") as f:
            f.write(b"x")
        os.makedirs(os.path.join(recv, "subdir"), exist_ok=True)
        assert client("--list") == 0
        out = LAST_STDOUT
        print(out)
        assert "test.bin" in out and "한글이름.txt" in out
        assert "unfinished" not in out and "subdir" not in out and "bad.bin" not in out
        print("    목록 확인 ✔")

        print("⑩ [목록] 인코딩/디코딩과 너무 긴 목록 처리 (서버 없이)")
        sys.path.insert(0, HERE)
        from protocol import MAX_PAYLOAD, decode_files, encode_files
        sample = [("a.txt", 1), ("한글.bin", 2**40), ("c" * 255, 0)]
        assert decode_files(encode_files(sample)) == (sample, False)
        assert decode_files(encode_files([])) == ([], False)
        many = [(f"file{i:06d}_" + "x" * 200, i) for i in range(10000)]
        payload = encode_files(many)
        assert len(payload) <= MAX_PAYLOAD
        got, truncated = decode_files(payload)
        assert truncated and 0 < len(got) < 10000 and got == many[:len(got)]
        print(f"    1만 개 중 {len(got):,}개만 담고 '잘림' 표시 ✔")
        def ratio_of(out):
            m = re.search(r"실제 전송 ([\d,]+) 바이트 \((\d+)%\)", out)
            return int(m.group(2))

        print("⑪ [압축] 압축이 잘 되는 파일을 --compress 로 업로드")
        text = os.path.join(tmp, "text.log")
        with open(text, "wb") as f:
            f.write(b"2026-12-02 INFO request handled in 12ms status=200\n" * 400000)  # 약 20MB
        assert client(text, "--compress") == 0
        r = ratio_of(LAST_STDOUT)
        assert same(text, os.path.join(recv, "text.log")) and r < 10
        print(f"    원본과 같음, 전송량은 원본의 {r}% ✔")

        print("⑫ [압축] 압축이 안 되는 랜덤 파일은 커지지 않아야 함")
        assert client(src, "--compress") == 0
        r = ratio_of(LAST_STDOUT)
        assert same(src, os.path.join(recv, "test.bin")) and 100 <= r <= 101
        print(f"    원본과 같음, 전송량은 원본의 {r}% (DATA로 자동 전환) ✔")

        print("⑬ [압축] 서버가 --compress 로 다운로드를 압축해서 보냄")
        server2 = subprocess.Popen(
            [sys.executable, "server.py", "--port", str(PORT + 1), "--out", recv, "--compress"],
            cwd=HERE, env=ENV)
        time.sleep(1.5)
        dl5 = os.path.join(tmp, "dl5")
        assert client("text.log", "--get", "--out", dl5, port=PORT + 1) == 0
        assert same(text, os.path.join(dl5, "text.log"))
        print("    압축 다운로드한 파일이 원본과 완전히 같음 ✔")

        print("⑭ [압축] 악의적인 DATA_Z 방어 (서버 없이)")
        from protocol import MsgType, ProtocolError, send_msg
        from transfer import receive_file
        import zlib

        def attack(payload):
            a, b = socket.socketpair()
            with a, b:
                send_msg(a, MsgType.DATA_Z, payload)
                try:
                    receive_file(b, os.path.join(tmp, "evil.bin"), 200 * 1024 * 1024, b"\0" * 32)
                except ProtocolError as e:
                    return str(e)
            return None

        bomb = zlib.compress(b"\0" * (50 * 1024 * 1024))
        msg = attack(bomb)
        assert msg and "폭탄" in msg
        print(f"    압축 폭탄({len(bomb):,}바이트 → 50MB) 거부 ✔")
        assert attack(b"this is not zlib data") is not None
        print("    깨진 압축 데이터 거부 ✔")
        assert attack(zlib.compress(b"hello world" * 1000)[:-5]) is not None
        print("    중간에 끊긴 압축 데이터 거부 ✔")
        # ------------------------------------------------------------ TLS
        from make_cert import make_cert
        from sniffer import start_sniffer
        crt, key = make_cert(os.path.join(tmp, "certs"))
        rogue_crt, _ = make_cert(os.path.join(tmp, "rogue"))  # 다른 서버(가짜)의 인증서
        TLS_PORT = PORT + 2
        server3 = subprocess.Popen(
            [sys.executable, "server.py", "--port", str(TLS_PORT), "--out", recv,
             "--tls", "--cert", crt, "--key", key], cwd=HERE, env=ENV)
        time.sleep(1.5)

        print("⑮ [TLS] 암호화 연결로 업로드와 다운로드")
        tls_txt = os.path.join(tmp, "tls.txt")
        with open(tls_txt, "wb") as f:
            f.write(b"hello tls\n" * 100000)
        assert client(tls_txt, "--tls", "--cafile", crt, port=TLS_PORT) == 0
        assert "TLSv1.3" in LAST_STDOUT
        assert same(tls_txt, os.path.join(recv, "tls.txt"))
        dl6 = os.path.join(tmp, "dl6")
        assert client("tls.txt", "--get", "--out", dl6, "--tls", "--cafile", crt, port=TLS_PORT) == 0
        assert same(tls_txt, os.path.join(dl6, "tls.txt"))
        print("    TLSv1.3으로 주고받은 파일이 원본과 같음 ✔")

        print("⑯ [TLS] 인증서를 믿을 수 없으면 접속 거부")
        assert client("--list", "--tls", port=TLS_PORT) != 0          # 자체 서명 인증서를 아무도 보증 안 함
        assert "인증서" in LAST_STDERR
        print("    --cafile 없이 접속 → 거부 ✔")
        assert client("--list", "--tls", "--cafile", rogue_crt, port=TLS_PORT) != 0  # 엉뚱한 인증서를 믿게 해도
        assert "인증서" in LAST_STDERR
        print("    다른 서버의 인증서를 믿게 해 놓고 접속 → 거부 (가짜 서버 방어) ✔")
        assert client("--list", "--tls", "--cafile", crt, "--host", "127.0.0.2", port=TLS_PORT) != 0
        assert "인증서" in LAST_STDERR
        print("    인증서에 없는 주소(127.0.0.2)로 접속 → 거부 ✔")

        print("⑰ [TLS] 평문 클라이언트는 TLS 서버가 거부하고, 서버는 계속 살아 있음")
        assert client(tls_txt, port=TLS_PORT) != 0
        assert client("--list", "--tls", "--cafile", crt, port=TLS_PORT) == 0
        print("    평문 접속 거부 후에도 정상 접속 가능 ✔")
        assert client("--list", "--tls", "--insecure", port=TLS_PORT) == 0
        print("    --insecure 는 인증서 확인 없이 접속됨 (경고 출력) ✔")

        print("⑱ [도청] 중간에서 몰래 엿보면 평문은 내용이 다 보이고, TLS는 보이지 않음")
        secret = os.path.join(tmp, "secret.txt")
        marker = b"TOP-SECRET-PASSWORD-hunter2"
        with open(secret, "wb") as f:
            f.write(marker + b"\n" * 5000)
        srv_plain, seen_plain = start_sniffer(PORT + 10, PORT, show_chunks=0)
        assert client(secret, port=PORT + 10) == 0
        srv_plain.close()
        blob = b"".join(seen_plain)
        assert marker in blob and b"secret.txt" in blob
        print(f"    평문: 도청자가 {len(blob):,}바이트를 가로챘고 파일 이름과 비밀 문구가 그대로 보임 ⚠")
        srv_tls, seen_tls = start_sniffer(PORT + 11, TLS_PORT, show_chunks=0)
        assert client(secret, "--tls", "--cafile", crt, port=PORT + 11) == 0
        srv_tls.close()
        blob = b"".join(seen_tls)
        assert len(blob) > 0 and marker not in blob and b"secret.txt" not in blob
        print(f"    TLS: 도청자가 {len(blob):,}바이트를 가로챘지만 비밀 문구와 파일 이름이 보이지 않음 ✔")
        # ------------------------------------------------------------ 인증 / 이름 변경 / 삭제
        from protocol import (ProtocolError, auth_response, decode_delete, decode_rename,
                              encode_delete, encode_rename)
        AUTH_PORT = PORT + 3
        PW = "pw-Correct-1"
        recv4 = os.path.join(tmp, "recv4")
        server4 = subprocess.Popen(
            [sys.executable, "server.py", "--port", str(AUTH_PORT), "--out", recv4,
             "--password", PW, "--allow-modify"], cwd=HERE, env=ENV)
        time.sleep(1.5)
        pw = ("--password", PW)

        print("⑲ [인증] 비밀번호 없이 / 틀리게 / 맞게 접속")
        assert client("--list", port=AUTH_PORT) != 0
        assert "비밀번호를 요구" in LAST_STDERR
        print("    비밀번호 없이 → 거부 ✔")
        t0 = time.time()
        assert client("--list", "--password", "wrong", port=AUTH_PORT) != 0
        assert "인증 실패" in LAST_STDERR and time.time() - t0 >= 1.0
        print("    틀린 비밀번호 → 거부 (대입 공격을 늦추려고 1초 지연) ✔")
        assert client("--list", *pw, port=AUTH_PORT) == 0
        assert client("--list", port=AUTH_PORT, env={"TTP_PASSWORD": PW}) == 0
        print("    맞는 비밀번호 (--password, 환경변수 TTP_PASSWORD 둘 다) → 허용 ✔")

        print("⑳ [인증] 비밀번호는 전선에 실리지 않지만, 파일 내용은 (TLS 없이는) 그대로 보임")
        small = os.path.join(tmp, "a.txt")
        with open(small, "wb") as f:
            f.write(b"alpha-content\n" * 1000)
        srv_s, seen = start_sniffer(PORT + 12, AUTH_PORT, show_chunks=0)
        assert client(small, *pw, port=PORT + 12) == 0
        srv_s.close()
        blob = b"".join(seen)
        assert PW.encode() not in blob
        assert b"alpha-content" in blob
        assert same(small, os.path.join(recv4, "a.txt"))
        print("    도청자가 비밀번호는 못 봤지만 파일 내용은 봤음 → 인증과 암호화는 별개 (TLS 필요) ✔")

        print("㉑ [이름 변경]")
        assert client("a.txt", "--rename", "b.txt", *pw, port=AUTH_PORT) == 0
        assert os.path.exists(os.path.join(recv4, "b.txt")) and not os.path.exists(os.path.join(recv4, "a.txt"))
        print("    a.txt → b.txt ✔")
        assert client(small, *pw, port=AUTH_PORT) == 0  # a.txt 를 다시 올려서 b.txt 와 충돌 상황을 만든다
        assert client("a.txt", "--rename", "b.txt", *pw, port=AUTH_PORT) != 0
        assert "이미 있습니다" in LAST_STDOUT
        assert os.path.exists(os.path.join(recv4, "a.txt")) and os.path.exists(os.path.join(recv4, "b.txt"))
        print("    이미 있는 이름으로 바꾸기 → 거부, 덮어쓰지 않음 ✔")
        assert client("nothing.txt", "--rename", "z.txt", *pw, port=AUTH_PORT) != 0
        print("    없는 파일 → 실패 ✔")
        assert client("a.txt", "--rename", "../escaped.txt", *pw, port=AUTH_PORT) == 0
        assert os.path.exists(os.path.join(recv4, "escaped.txt"))
        assert not os.path.exists(os.path.join(tmp, "escaped.txt"))
        print("    '../escaped.txt' 로 바꿔도 폴더 밖으로 나가지 못하고 이름만 남음 ✔")
        assert client("b.txt", "--rename", "x.part", *pw, port=AUTH_PORT) != 0
        assert os.path.exists(os.path.join(recv4, "b.txt"))
        print("    .part 이름으로 바꾸기 → 거부 ✔")

        print("㉒ [삭제]")
        assert client("b.txt", "--delete", *pw, port=AUTH_PORT) != 0  # 확인 질문에 답이 없으면(EOF) 취소
        assert os.path.exists(os.path.join(recv4, "b.txt"))
        print("    확인 질문에 답이 없으면 취소됨, 파일 그대로 ✔")
        assert client("b.txt", "--delete", "--yes", *pw, port=AUTH_PORT) == 0
        assert not os.path.exists(os.path.join(recv4, "b.txt"))
        print("    --yes 로 삭제 ✔")
        assert client("b.txt", "--delete", "--yes", *pw, port=AUTH_PORT) != 0
        print("    이미 없는 파일 삭제 → 실패 ✔")

        print("㉓ [수정 금지] --allow-modify 없는 서버는 이름 변경/삭제를 거부")
        assert client("test.bin", "--rename", "t2.bin") != 0 and "허용하지 않습니다" in LAST_STDOUT
        assert client("test.bin", "--delete", "--yes") != 0 and "허용하지 않습니다" in LAST_STDOUT
        assert os.path.exists(os.path.join(recv, "test.bin")) and not os.path.exists(os.path.join(recv, "t2.bin"))
        print("    기본 서버에서는 수정 불가, 파일 그대로 ✔")

        print("㉔ [메시지 형식] RENAME / DELETE 인코딩과 인증 함수 (서버 없이)")
        assert decode_rename(encode_rename("옛이름.txt", "새이름.txt")) == ("옛이름.txt", "새이름.txt")
        assert decode_delete(encode_delete("지울것.txt")) == "지울것.txt"
        for bad in (b"", b"\x05ab", b"\x00abc", b"\x03abc"):
            try:
                decode_rename(bad)
                raise AssertionError(f"잘못된 RENAME 이 통과함: {bad!r}")
            except ProtocolError:
                pass
        try:
            decode_delete(b"")
            raise AssertionError("빈 DELETE 가 통과함")
        except ProtocolError:
            pass
        n1, n2 = os.urandom(16), os.urandom(16)
        assert len(auth_response("pw", n1)) == 32
        assert auth_response("pw", n1) == auth_response("pw", n1)
        assert auth_response("pw", n1) != auth_response("pw", n2)   # nonce 가 다르면 응답도 다름 (재전송 방지)
        assert auth_response("pw", n1) != auth_response("PW", n1)   # 비밀번호가 다르면 응답도 다름
        print("    ✔")
        print("\n모든 테스트 통과")
    finally:
        for p in (server, server2, server3, server4):
            if p:
                p.terminate()
                p.wait()


if __name__ == "__main__":
    main()
