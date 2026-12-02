"""
TLS 인증서 만들기 (연습용 '자체 서명' 인증서)

    python make_cert.py                         # 이 컴퓨터(localhost)에서 실험할 때
    python make_cert.py --san 192.168.0.10      # 다른 컴퓨터에서 이 서버 IP로 접속할 때
    python make_cert.py --san myserver.local

만들어지는 파일 두 개:
    server.crt  인증서(공개해도 됨). 클라이언트에게 나눠 주고 --cafile 로 지정합니다.
    server.key  비밀키(절대 공개 금지!). 서버만 가지고 있어야 합니다. GitHub에 올리면 안 됩니다.

인증서가 하는 일: "이 서버는 진짜 내가 접속하려던 그 서버다"를 클라이언트가 확인하게 해 줍니다.
암호화만 해서는 중간자(MITM)가 서버인 척하는 걸 막지 못합니다. 인증서의 서명이 그 신분증 역할입니다.
(진짜 서비스에서는 Let's Encrypt 같은 공인 기관이 서명한 인증서를 씁니다.)

인증서를 만들려면 openssl 프로그램이 필요합니다. Git for Windows에 포함되어 있습니다.
"""

import argparse
import ipaddress
import os
import shutil
import subprocess
import sys

GIT_OPENSSL_PATHS = [
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
]


def find_openssl() -> str:
    found = shutil.which("openssl")
    if found:
        return found
    for path in GIT_OPENSSL_PATHS:
        if os.path.exists(path):
            return path
    raise FileNotFoundError("openssl 을 찾을 수 없습니다. Git for Windows 또는 OpenSSL을 설치하세요.")


def san_entry(value: str) -> str:
    """IP 주소면 IP:..., 아니면 DNS:... 로 구분합니다."""
    try:
        ipaddress.ip_address(value)
        return f"IP:{value}"
    except ValueError:
        return f"DNS:{value}"


def make_cert(out_dir: str = ".", extra_san: tuple = (), days: int = 365) -> tuple:
    """server.crt / server.key 를 만들고 (crt 경로, key 경로)를 돌려줍니다."""
    os.makedirs(out_dir, exist_ok=True)
    crt = os.path.join(out_dir, "server.crt")
    key = os.path.join(out_dir, "server.key")
    sans = ["DNS:localhost", "IP:127.0.0.1", *(san_entry(v) for v in extra_san)]
    cmd = [
        find_openssl(), "req", "-x509",
        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",  # 타원곡선 키: 작고 빠름
        "-nodes", "-keyout", key, "-out", crt,
        "-days", str(days), "-subj", "/CN=TTP Server",
        "-addext", "subjectAltName=" + ",".join(sans),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"인증서 생성 실패:\n{r.stderr}")
    return crt, key


def main() -> None:
    parser = argparse.ArgumentParser(description="TTP용 자체 서명 TLS 인증서 만들기")
    parser.add_argument("--out", default=".", help="저장할 폴더 (기본: 현재 폴더)")
    parser.add_argument("--san", action="append", default=[],
                        help="접속에 쓸 IP나 이름을 추가 (여러 번 가능). localhost 와 127.0.0.1 은 기본 포함")
    parser.add_argument("--days", type=int, default=365, help="유효 기간(일)")
    args = parser.parse_args()
    try:
        crt, key = make_cert(args.out, tuple(args.san), args.days)
    except (FileNotFoundError, RuntimeError) as e:
        sys.exit(str(e))
    print(f"인증서: {crt}  (클라이언트에게 나눠 줘도 됨)")
    print(f"비밀키: {key}  (절대 공개 금지! GitHub에 올리지 마세요)")
    print("접속에 쓸 수 있는 이름: localhost, 127.0.0.1" + "".join(", " + v for v in args.san))


if __name__ == "__main__":
    main()
