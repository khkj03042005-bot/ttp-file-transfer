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

병렬 전송:
    --parallel 4            연결 4개로 파일의 다른 구간을 동시에 보냄 (--get 이면 동시에 받음)
"""

import argparse
import os
import socket
import ssl
import sys
import threading
import time
import unicodedata

from protocol import (
    MAX_PARALLEL, SESSION_ID_SIZE, MsgType, auth_response, decode_accept, decode_files,
    decode_offer, decode_result, encode_delete, encode_finish, encode_get, encode_offer,
    encode_part, encode_rename, encode_rget, file_sha256, recv_msg, send_msg, split_ranges,
)
from transfer import (
    StopTransfer, receive_file, receive_range, resume_offset, safe_filename, send_file,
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


# ---------------------------------------------------------------- 병렬 전송
#
# 파일을 N개 구간으로 나눠 연결 N개로 동시에 보내거나 받습니다.
#
# 왜 빨라질 수 있을까? TCP 연결 하나가 '왕복 한 번(RTT) 동안' 보낼 수 있는 양은 창(window) 크기가
# 정합니다.  속도 ≈ 창 / RTT.  거리가 멀어 RTT가 크면 연결 하나는 회선을 다 못 채우고,
# 연결이 N개면 창도 N개라서 속도가 거의 N배가 됩니다. (회선 용량에 닿을 때까지)
# 반대로 RTT가 작은 같은 컴퓨터/같은 랜에서는 연결 하나로 이미 충분해서 별 이득이 없습니다.

def connect(args, ctx=None) -> socket.socket:
    """서버에 연결 하나를 엽니다 (--tls 면 TLS까지). 병렬 전송은 구간마다 이 연결을 하나씩 씁니다."""
    raw = socket.create_connection((args.host, args.port))
    if ctx is None:
        return raw
    try:
        return ctx.wrap_socket(raw, server_hostname=args.host)
    except BaseException:
        raw.close()
        raise


class SharedProgress:
    """연결 여러 개가 보고하는 진행량을 합쳐서 한 줄로 보여 줍니다."""

    def __init__(self, total: int):
        self.total, self.done = total, 0
        self._lock = threading.Lock()
        self._last = 0.0

    def add(self, n: int) -> None:
        with self._lock:
            self.done += n
            now = time.perf_counter()
            if now - self._last >= 0.2 or self.done >= self.total:
                self._last = now
                print(f"\r진행 {self.done:,}/{self.total:,} ({self.done * 100 // max(self.total, 1)}%)",
                      end="", flush=True)


def run_workers(jobs) -> list[str]:
    """jobs: 인자 없는 함수들. 각각을 스레드로 동시에 돌리고, 실패 메시지 목록을 돌려줍니다."""
    errors: list[str] = []
    lock = threading.Lock()

    def guard(i, job):
        try:
            job()
        except (Exception, SystemExit) as e:     # 스레드 안의 sys.exit 도 잡아서 알려 줌
            with lock:
                errors.append(f"연결 {i + 1}: {e.code if isinstance(e, SystemExit) else e}")

    threads = [threading.Thread(target=guard, args=(i, job)) for i, job in enumerate(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


def expect(sock, args, want: MsgType, what: str) -> bytes:
    """첫 응답을 받아 want 종류인지 확인합니다 (비밀번호 요구 처리 포함)."""
    msg_type, payload = first_reply(sock, args)
    if msg_type == MsgType.ERROR:
        raise RuntimeError(f"서버가 거부: {payload.decode('utf-8', 'replace')}")
    if msg_type != want:
        raise RuntimeError(f"{what}: 예상치 못한 응답 {msg_type.name}")
    return payload


def parallel_upload(args, ctx) -> int:
    size = os.path.getsize(args.file)
    ranges = split_ranges(size, args.parallel)
    if len(ranges) <= 1:
        print("파일이 작아서 연결 1개로 보냅니다")
        with connect(args, ctx) as sock:
            return upload(sock, args)
    print(f"SHA-256 계산 중... ({size:,} 바이트)")
    digest = file_sha256(args.file)
    name = os.path.basename(args.file)
    sid = os.urandom(SESSION_ID_SIZE)
    prog = SharedProgress(size)
    print(f"연결 {len(ranges)}개로 나눠 보냄: 구간 크기 약 {ranges[0][1]:,} 바이트")

    def part_job(idx: int, start: int, length: int):
        def job():
            with connect(args, ctx) as sock:
                send_msg(sock, MsgType.PART, encode_part(sid, size, digest, start, length, name))
                expect(sock, args, MsgType.ACCEPT, "PART")
                last = [start]

                def on_progress(done: int) -> None:      # send_file 은 '파일 기준 위치'를 알려 줌
                    prog.add(done - last[0])
                    last[0] = done
                send_file(sock, args.file, start, on_progress,
                          corrupt=args.corrupt and idx == 0, compress=args.compress, end=start + length)
                ok, message = decode_result(expect(sock, args, MsgType.RESULT, "구간 결과"))
                if not ok:
                    raise RuntimeError(message)
        return job

    t0 = time.perf_counter()
    errors = run_workers([part_job(i, s, n) for i, (s, n) in enumerate(ranges)])
    print()
    if errors:
        print("실패한 연결이 있어 전체를 확정하지 않았습니다:")
        for e in errors:
            print("  ", e)
        print("(병렬 업로드는 이어받기를 지원하지 않습니다. 다시 실행하면 처음부터 보냅니다)")
        return 1

    with connect(args, ctx) as sock:      # 모든 구간이 도착 → 서버에게 전체 검증과 이름 확정을 요청
        send_msg(sock, MsgType.FINISH, encode_finish(sid))
        ok, message = decode_result(expect(sock, args, MsgType.RESULT, "FINISH"))
    elapsed = time.perf_counter() - t0
    print(f"{'성공' if ok else '실패'}: {message}")
    print(f"연결 {len(ranges)}개, {size:,} 바이트, {elapsed:.2f}초, {size / elapsed / 1024 / 1024:.1f} MB/s")
    return 0 if ok else 1


def parallel_download(args, ctx) -> int:
    os.makedirs(args.out, exist_ok=True)
    name = safe_filename(args.file)
    final_path = os.path.join(args.out, name)
    part_path = final_path + ".part"

    # 1) 크기와 해시를 먼저 알아야 구간을 나눌 수 있습니다: 길이 0짜리 RGET 으로 물어봄
    with connect(args, ctx) as sock:
        send_msg(sock, MsgType.RGET, encode_rget(0, 0, name))
        size, digest, _ = decode_offer(expect(sock, args, MsgType.OFFER, "RGET"))
        recv_msg(sock)            # 길이 0 요청이라 DATA 없이 END 만 옴. 소비하고 닫는다
    ranges = split_ranges(size, args.parallel)
    if len(ranges) <= 1:
        print("파일이 작아서 연결 1개로 받습니다")
        with connect(args, ctx) as sock:
            return download(sock, args)

    if os.path.exists(part_path):
        print("[알림] 받다 만 .part 가 있지만, 병렬 다운로드는 이어받기를 지원하지 않아 처음부터 받습니다")
    with open(part_path, "wb") as f:
        f.truncate(size)          # 최종 크기로 미리 잡아 둠: 구간마다 자기 위치에 쓰면 됨
    print(f"'{name}' {size:,} 바이트를 연결 {len(ranges)}개로 나눠 받음: 구간 크기 약 {ranges[0][1]:,} 바이트")
    prog = SharedProgress(size)

    def range_job(start: int, length: int):
        def job():
            with connect(args, ctx) as sock:
                send_msg(sock, MsgType.RGET, encode_rget(start, length, name))
                got_size, got_digest, _ = decode_offer(expect(sock, args, MsgType.OFFER, "RGET"))
                if (got_size, got_digest) != (size, digest):
                    raise RuntimeError("받는 도중 서버의 파일이 바뀌었습니다")
                receive_range(sock, part_path, start, length, prog.add)
        return job

    t0 = time.perf_counter()
    errors = run_workers([range_job(s, n) for s, n in ranges])
    print()
    if errors:
        print("실패한 연결이 있습니다:")
        for e in errors:
            print("  ", e)
        return 1
    if file_sha256(part_path) != digest:
        os.remove(part_path)
        print("실패: SHA-256 불일치 - 파일이 손상됨")
        return 1
    os.replace(part_path, final_path)
    elapsed = time.perf_counter() - t0
    print(f"성공: 저장 완료: {name}")
    print(f"연결 {len(ranges)}개, {size:,} 바이트, {elapsed:.2f}초, {size / elapsed / 1024 / 1024:.1f} MB/s")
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
    parser.add_argument("--parallel", type=int, default=1, metavar="N",
                        help=f"연결 N개로 파일의 다른 구간을 동시에 보내거나(--get 이면 받음). "
                             f"거리가 멀어 지연이 큰 망에서 빨라짐 (1~{MAX_PARALLEL}, 이어받기는 지원 안 함)")
    args = parser.parse_args()
    if not 1 <= args.parallel <= MAX_PARALLEL:
        parser.error(f"--parallel 은 1~{MAX_PARALLEL} 사이여야 합니다")
    if args.parallel > 1 and (args.list or args.rename or args.delete):
        parser.error("--parallel 은 업로드와 다운로드(--get)에만 쓸 수 있습니다")
    if args.parallel > 1 and args.stop_after:
        parser.error("--parallel 은 --stop-after 와 같이 쓸 수 없습니다")
    if not args.list and not args.file:
        parser.error("파일을 지정하거나 --list 를 사용하세요")
    if sum([args.get, bool(args.rename), args.delete, args.list]) > 1:
        parser.error("--get, --rename, --delete, --list 는 하나만 쓸 수 있습니다")
    args.password = args.password or os.environ.get("TTP_PASSWORD") or None

    if args.parallel > 1:
        ctx = make_tls_context(args) if args.tls else None     # TLS 설정은 한 번만 만들고 연결마다 씀
        try:
            return parallel_download(args, ctx) if args.get else parallel_upload(args, ctx)
        except RuntimeError as e:
            sys.exit(f"\n[오류] {e}")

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
