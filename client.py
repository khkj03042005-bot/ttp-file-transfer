"""
TTP 클라이언트: 서버로 파일을 보내거나(업로드), 서버에서 파일을 받아 옵니다(다운로드).

    업로드:    python client.py 보낼파일.zip --host 127.0.0.1 --port 9000
    다운로드:  python client.py 받을파일.zip --get --out downloads
    목록 보기: python client.py --list
    이름 변경: python client.py 옛이름.txt --rename 새이름.txt   (서버가 --allow-modify)
    삭제:      python client.py 지울파일.txt --delete            (서버가 --allow-modify)

서버가 비밀번호를 요구하면 모든 명령에 --password 비밀번호 를 붙입니다.

실험용 옵션:
    --stop-after 10000000   10MB만 보내거나 받고 일부러 연결을 끊음 (이어받기 실험)
    --corrupt               (업로드) 데이터 한 바이트를 일부러 망가뜨림 (해시 검증 실험)
    --compress              (업로드) 조각을 압축해서 보냄 (다운로드 압축은 서버의 --compress)
"""

import argparse
import os
import socket
import ssl
import sys
import time
import unicodedata

from protocol import (
    MsgType, auth_response, decode_accept, decode_files, decode_offer,
    decode_result, encode_delete, encode_get, encode_offer, encode_rename,
    file_sha256, recv_msg, send_msg,
)
from transfer import (
    StopTransfer, receive_file, resume_offset, safe_filename, send_file,
)


def make_progress(size: int, start_offset: int, stop_after: int):
    """진행률 표시 함수를 만듭니다. 화면 출력은 느리므로 0.2초마다만 갱신합니다."""
    last_print = 0.0

    def progress(done: int) -> None:
        nonlocal last_print
        now = time.perf_counter()
        if now - last_print >= 0.2 or done == size:
            last_print = now
            print(f"\r진행 {done:,}/{size:,} ({done * 100 // max(size, 1)}%)",
                  end="", flush=True)
        if stop_after and done - start_offset >= stop_after:
            raise StopTransfer(done)

    return progress


def first_reply(sock, args):
    """첫 요청을 보낸 뒤의 첫 응답을 받습니다. 서버가 비밀번호를 요구(CHALLENGE)하면 증명하고 다시 받습니다.

    서버가 비밀번호를 요구하는지 클라이언트는 미리 모르기 때문에, 항상 요청부터 보내고
    '응답 대신 CHALLENGE가 오면' 그때 AUTH로 답합니다. 이 함수를 쓰면 모든 명령이 인증을 자동으로 지원합니다.
    """
    msg_type, payload = recv_msg(sock)
    if msg_type == MsgType.CHALLENGE:
        if not args.password:
            sys.exit("서버가 비밀번호를 요구합니다. --password 로 주거나 환경변수 TTP_PASSWORD 를 설정하세요.")
        send_msg(sock, MsgType.AUTH, auth_response(args.password, payload))
        msg_type, payload = recv_msg(sock)
    return msg_type, payload


def simple_result(sock, args) -> int:
    """RESULT(성공/실패 + 메시지) 한 개를 받아 보여 줍니다. 이름 변경과 삭제가 씁니다."""
    msg_type, payload = first_reply(sock, args)
    if msg_type != MsgType.RESULT:
        sys.exit(f"서버가 거부: {payload.decode('utf-8', 'replace')}")
    ok, message = decode_result(payload)
    print(f"{'성공' if ok else '실패'}: {message}")
    return 0 if ok else 1


def rename_file(sock, args) -> int:
    send_msg(sock, MsgType.RENAME, encode_rename(args.file, args.rename))
    return simple_result(sock, args)


def delete_file(sock, args) -> int:
    if not args.yes:
        try:
            answer = input(f"서버의 '{args.file}' 파일을 정말 삭제할까요? 되돌릴 수 없습니다. (y/N) ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("취소했습니다.")
            return 1
    send_msg(sock, MsgType.DELETE, encode_delete(args.file))
    return simple_result(sock, args)


def upload(sock, args) -> int:
    size = os.path.getsize(args.file)
    print(f"SHA-256 계산 중... ({size:,} 바이트)")
    digest = file_sha256(args.file)

    # OFFER → ACCEPT(서버가 이어받을 위치를 알려 줌)
    send_msg(sock, MsgType.OFFER,
             encode_offer(size, digest, os.path.basename(args.file)))
    msg_type, payload = first_reply(sock, args)
    if msg_type == MsgType.ERROR:
        sys.exit(f"서버가 거부: {payload.decode('utf-8', 'replace')}")
    if msg_type != MsgType.ACCEPT:
        sys.exit(f"예상치 못한 응답: {msg_type.name}")
    offset = decode_accept(payload)
    if offset:
        print(f"서버에 이미 {offset:,} 바이트가 있음 → 그 뒤부터 이어서 전송")

    start = time.perf_counter()
    progress = make_progress(size, offset, args.stop_after)
    sent, msgs, wire = send_file(sock, args.file, offset, progress,
                                 args.corrupt, args.compress)

    msg_type, payload = recv_msg(sock)
    elapsed = time.perf_counter() - start
    print()
    if msg_type != MsgType.RESULT:
        sys.exit(f"오류 응답: {payload.decode('utf-8', 'replace')}")
    ok, message = decode_result(payload)
    speed = sent / elapsed / 1024 / 1024 if elapsed > 0 else 0
    print(f"{'성공' if ok else '실패'}: {message}")
    print(f"이번에 보낸 양 {sent:,} 바이트, {elapsed:.2f}초, {speed:.1f} MB/s")
    print(f"DATA 메시지 {msgs:,}개 (헤더 오버헤드 {msgs * 8:,} 바이트)")
    if args.compress:
        print(f"압축: 원본 {sent:,} → 실제 전송 {wire:,} 바이트 ({wire * 100 // max(sent, 1)}%)")
    return 0 if ok else 1


def download(sock, args) -> int:
    os.makedirs(args.out, exist_ok=True)
    # 서버가 알려 주는 이름이 아니라, 내가 요청한 이름(에서 경로를 뗀 것)으로 저장합니다.
    name = safe_filename(args.file)
    final_path = os.path.join(args.out, name)

    # 이어받기: 받다 만 .part 가 있으면 그 크기를 서버에게 알려 준다 (받는 쪽이 offset을 안다)
    part_path = final_path + ".part"
    offset = os.path.getsize(part_path) if os.path.exists(part_path) else 0
    if offset:
        print(f"받다 만 파일이 있음 ({offset:,} 바이트) → 그 뒤부터 이어서 요청")

    send_msg(sock, MsgType.GET, encode_get(offset, name))
    msg_type, payload = first_reply(sock, args)
    if msg_type == MsgType.ERROR:
        sys.exit(f"서버가 거부: {payload.decode('utf-8', 'replace')}")
    if msg_type != MsgType.OFFER:
        sys.exit(f"예상치 못한 응답: {msg_type.name}")
    size, digest, _ = decode_offer(payload)
    print(f"'{name}' {size:,} 바이트 다운로드 (offset={offset:,})")

    start = time.perf_counter()
    progress = make_progress(size, offset, args.stop_after)
    ok, message = receive_file(sock, final_path, size, digest, offset, progress)
    elapsed = time.perf_counter() - start
    got = size - offset
    speed = got / elapsed / 1024 / 1024 if elapsed > 0 else 0
    print()
    print(f"{'성공' if ok else '실패'}: {message}")
    print(f"이번에 받은 양 {got:,} 바이트, {elapsed:.2f}초, {speed:.1f} MB/s")
    return 0 if ok else 1


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def display_width(text: str) -> int:
    """화면에서 차지하는 칸 수. 한글 같은 전각 문자는 2칸으로 센다."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def pad(text: str, width: int) -> str:
    return text + " " * (width - display_width(text))


def list_files(sock, args) -> int:
    send_msg(sock, MsgType.LIST)
    msg_type, payload = first_reply(sock, args)
    if msg_type == MsgType.ERROR:
        sys.exit(f"서버가 거부: {payload.decode('utf-8', 'replace')}")
    if msg_type != MsgType.FILES:
        sys.exit(f"예상치 못한 응답: {msg_type.name}")
    entries, truncated = decode_files(payload)
    if not entries:
        print("서버에 파일이 없습니다.")
        return 0
    width = max(display_width(name) for name, _ in entries)
    width = max(width, display_width("이름"))
    print(pad("이름", width) + f"  {'크기':>10}")
    print(f"{'-' * width}  {'-' * 10}")
    for name, size in entries:
        print(pad(name, width) + f"  {human_size(size):>10}")
    print(f"\n총 {len(entries)}개 파일" + (" (목록이 너무 길어 일부만 표시됨)" if truncated else ""))
    return 0


def make_tls_context(args) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if args.insecure:
        # 위험: 암호화는 되지만 '누구와 통신하는지'를 확인하지 않아 중간자 공격에 무방비입니다.
        print("[경고] --insecure: 서버 인증서를 확인하지 않습니다. 연습용으로만 쓰세요!")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        if args.cafile:
            ctx.load_verify_locations(args.cafile)  # 이 인증서(자체 서명)를 믿겠다고 지정
        else:
            ctx.load_default_certs()  # 운영체제가 믿는 공인 기관들 (자체 서명 인증서는 통과 못 함)
    return ctx


def main() -> int:
    parser = argparse.ArgumentParser(description="TTP 파일 전송 클라이언트")
    parser.add_argument("file", nargs="?",
                        help="업로드: 보낼 파일 경로 / 다운로드(--get): 서버에 있는 파일 이름")
    parser.add_argument("--list", action="store_true", help="서버에 있는 파일 목록 보기")
    parser.add_argument("--get", action="store_true", help="업로드 대신 서버에서 다운로드")
    parser.add_argument("--rename", metavar="새이름",
                        help="서버에 있는 파일(file)의 이름을 새이름으로 바꿈 (서버가 --allow-modify 여야 함)")
    parser.add_argument("--delete", action="store_true",
                        help="서버에 있는 파일(file)을 삭제 (서버가 --allow-modify 여야 함)")
    parser.add_argument("--yes", action="store_true", help="삭제할 때 확인 질문을 건너뜀")
    parser.add_argument("--password",
                        help="서버 비밀번호 (환경변수 TTP_PASSWORD 로도 줄 수 있음. "
                             "명령어에 직접 쓰면 터미널 기록에 남습니다)")
    parser.add_argument("--out", default="downloads", help="다운로드한 파일을 저장할 폴더")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--stop-after", type=int, default=0,
                        help="이 바이트만큼 보내거나 받은 뒤 연결을 끊음 (실험용)")
    parser.add_argument("--tls", action="store_true", help="TLS 암호화로 접속 (서버도 --tls 여야 함)")
    parser.add_argument("--cafile", help="--tls 일 때 믿을 서버 인증서 (server.crt)")
    parser.add_argument("--insecure", action="store_true",
                        help="--tls 일 때 서버 인증서를 확인하지 않음 (위험, 연습용)")
    parser.add_argument("--compress", action="store_true",
                        help="(업로드) 조각을 zlib으로 압축해서 보냄. 줄지 않는 조각은 그대로 보냄")
    parser.add_argument("--corrupt", action="store_true",
                        help="(업로드) 첫 조각의 한 바이트를 뒤집음 (실험용)")
    args = parser.parse_args()
    if not args.list and not args.file:
        parser.error("파일을 지정하거나 --list 를 사용하세요")
    if sum([args.get, bool(args.rename), args.delete, args.list]) > 1:
        parser.error("--get, --rename, --delete, --list 는 하나만 쓸 수 있습니다")
    args.password = args.password or os.environ.get("TTP_PASSWORD") or None

    with socket.create_connection((args.host, args.port)) as raw:
        sock = raw
        if args.tls:
            # server_hostname: 인증서의 이름(SAN)과 내가 접속한 주소가 같은지 확인하는 데 쓰임
            sock = make_tls_context(args).wrap_socket(raw, server_hostname=args.host)
            print(f"TLS 연결됨: {sock.version()}, 암호 {sock.cipher()[0]}")
        try:
            if args.list:
                return list_files(sock, args)
            if args.rename:
                return rename_file(sock, args)
            if args.delete:
                return delete_file(sock, args)
            return download(sock, args) if args.get else upload(sock, args)
        except StopTransfer as e:
            print(f"\n[실험] {e.args[0]:,} 바이트까지 하고 연결을 끊습니다")
            return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FileNotFoundError as e:
        sys.exit(f"\n[오류] 파일을 찾을 수 없습니다: {e.filename}")
    except ssl.SSLCertVerificationError as e:
        sys.exit(f"\n[오류] 서버 인증서를 믿을 수 없습니다: {e.verify_message}\n"
                 "서버가 만든 server.crt 를 --cafile server.crt 로 지정하세요. "
                 "(접속 주소가 인증서의 이름과 다를 때도 이 오류가 납니다: make_cert.py --san 으로 추가)")
    except ssl.SSLError as e:
        sys.exit(f"\n[오류] TLS 오류: {e}\n서버가 --tls 로 켜져 있는지, 또는 연결이 도중에 끊겼는지 확인하세요.")
    except ConnectionRefusedError:
        sys.exit("\n[오류] 서버에 연결할 수 없습니다. 서버가 켜져 있는지, 포트 번호가 맞는지 확인하세요.")
    except (ConnectionError, OSError) as e:
        sys.exit(f"\n[오류] 전송 중 연결이 끊겼습니다 ({e}). 서버를 다시 켜고 보내면 이어서 전송됩니다.")
