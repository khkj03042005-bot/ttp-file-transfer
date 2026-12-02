"""
TTP 서버: 파일을 받아 저장하고(업로드), 요청받은 파일을 보내 줍니다(다운로드).

    python server.py --port 9000 --out received

첫 메시지로 무엇을 하려는지 구분합니다.
  OFFER → 업로드:   클라이언트가 파일을 보냄 → 서버가 receive_file()
  GET   → 다운로드: 클라이언트가 파일을 요청 → 서버가 send_file()
  LIST  → 목록:     클라이언트가 파일 목록을 요청 → 서버가 FILES로 답함
  RENAME / DELETE → 이름 변경 / 삭제 (서버를 --allow-modify 로 켰을 때만)

--password 를 주면 모든 요청 전에 비밀번호를 증명해야 합니다 (CHALLENGE → AUTH).
"""

import argparse
import hmac
import os
import secrets
import socket
import ssl
import threading
import time

from protocol import (
    NONCE_SIZE, MsgType, ProtocolError, auth_response, decode_delete, decode_get,
    decode_offer, decode_rename, encode_accept, encode_files, encode_offer,
    encode_result, file_sha256, recv_msg, send_msg,
)
from transfer import receive_file, resume_offset, safe_filename, send_file


def handle_upload(conn, peer, payload, out_dir):
    size, digest, name = decode_offer(payload)
    safe_name = safe_filename(name)
    final_path = os.path.join(out_dir, safe_name)

    # 받다 만 .part 가 있으면 그 지점부터 (받는 쪽이 offset을 알려 준다)
    offset = resume_offset(final_path, size)
    print(f"[{peer}] 업로드 '{safe_name}' {size:,} 바이트 수신 시작 (offset={offset:,})")
    send_msg(conn, MsgType.ACCEPT, encode_accept(offset))

    ok, message = receive_file(conn, final_path, size, digest, offset)
    send_msg(conn, MsgType.RESULT, encode_result(ok, message))
    print(f"[{peer}] {'수신 완료 및 검증 성공' if ok else '실패: ' + message}")


def handle_download(conn, peer, payload, out_dir, compress=False):
    offset, name = decode_get(payload)  # 이어받을 위치는 받는 쪽(클라이언트)이 정해서 보냄
    safe_name = safe_filename(name)
    path = os.path.join(out_dir, safe_name)

    if not os.path.isfile(path):
        print(f"[{peer}] 다운로드 요청 '{safe_name}': 파일 없음")
        send_msg(conn, MsgType.ERROR, f"서버에 '{safe_name}' 파일이 없습니다".encode("utf-8"))
        return
    size = os.path.getsize(path)
    if offset > size:
        print(f"[{peer}] 다운로드 요청 '{safe_name}': offset({offset:,}) > 크기({size:,})")
        send_msg(conn, MsgType.ERROR,
                 "offset이 파일 크기보다 큽니다. 받다 만 .part 파일을 지우고 다시 시도하세요".encode("utf-8"))
        return

    # 파일 정보(크기, 해시)를 먼저 알려 준다. 업로드 때 쓰던 OFFER 형식을 그대로 재사용.
    send_msg(conn, MsgType.OFFER, encode_offer(size, file_sha256(path), safe_name))
    print(f"[{peer}] 다운로드 '{safe_name}' {size:,} 바이트 전송 시작 (offset={offset:,})")
    sent, _, wire = send_file(conn, path, offset, compress=compress)
    note = f", 실제 전송 {wire:,} 바이트 ({wire * 100 // max(sent, 1)}%)" if compress else ""
    print(f"[{peer}] 다운로드 전송 완료 (원본 {sent:,} 바이트{note})")


def handle_list(conn, peer, out_dir):
    # 폴더 안의 '완성된 일반 파일'만. 받는 중인 .part 와 하위 폴더는 보여 주지 않는다.
    entries = []
    with os.scandir(out_dir) as it:
        for e in it:
            if e.is_file() and not e.name.endswith(".part"):
                entries.append((e.name, e.stat().st_size))
    entries.sort()
    send_msg(conn, MsgType.FILES, encode_files(entries))
    print(f"[{peer}] 파일 목록 요청: {len(entries)}개")


def handle_rename(conn, peer, payload, out_dir):
    old, new = decode_rename(payload)
    old, new = safe_filename(old), safe_filename(new)  # 경로가 섞여 있어도 이름만 남긴다
    old_path, new_path = os.path.join(out_dir, old), os.path.join(out_dir, new)

    if not os.path.isfile(old_path):
        ok, message = False, f"서버에 '{old}' 파일이 없습니다"
    elif os.path.exists(new_path):
        ok, message = False, f"'{new}' 은(는) 이미 있습니다 (덮어쓰지 않습니다)"
    else:
        os.rename(old_path, new_path)
        ok, message = True, f"이름 변경 완료: {old} → {new}"
    send_msg(conn, MsgType.RESULT, encode_result(ok, message))
    print(f"[{peer}] 이름 변경 요청 '{old}' → '{new}': {'성공' if ok else message}")


def handle_delete(conn, peer, payload, out_dir):
    name = safe_filename(decode_delete(payload))
    path = os.path.join(out_dir, name)
    if not os.path.isfile(path):
        ok, message = False, f"서버에 '{name}' 파일이 없습니다"
    else:
        os.remove(path)
        ok, message = True, f"삭제 완료: {name}"
    send_msg(conn, MsgType.RESULT, encode_result(ok, message))
    print(f"[{peer}] 삭제 요청 '{name}': {'성공' if ok else message}")


def authenticate(conn, password: str) -> None:
    """비밀번호를 아는 클라이언트인지 확인합니다. 실패하면 ProtocolError."""
    nonce = secrets.token_bytes(NONCE_SIZE)  # 접속마다 새로 뽑음 → 가로챈 응답을 재사용할 수 없다
    send_msg(conn, MsgType.CHALLENGE, nonce)
    msg_type, payload = recv_msg(conn)
    # compare_digest: 앞에서부터 한 글자씩 비교하면 '몇 번째까지 맞았는지'가 시간 차이로 새어 나갑니다.
    # 어디가 틀렸든 같은 시간이 걸리도록 비교하는 전용 함수를 씁니다.
    if msg_type != MsgType.AUTH or not hmac.compare_digest(payload, auth_response(password, nonce)):
        time.sleep(1)  # 틀릴 때마다 1초 지연 → 비밀번호를 마구 대입하는 속도를 늦춘다
        raise ProtocolError("인증 실패: 비밀번호가 맞지 않습니다")


def make_tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # 옛 버전(약한 암호)은 아예 받지 않는다
    ctx.load_cert_chain(cert, key)
    return ctx


def handle_client(conn: socket.socket, addr, out_dir: str, compress: bool = False,
                  tls_ctx: ssl.SSLContext | None = None, password: str | None = None,
                  allow_modify: bool = False) -> None:
    peer = f"{addr[0]}:{addr[1]}"
    if tls_ctx:
        # TLS 핸드셰이크는 연결마다 만든 이 스레드 안에서 합니다. (accept 루프에서 하면
        # 핸드셰이크를 일부러 질질 끄는 접속 하나가 서버 전체를 멈추게 할 수 있습니다.)
        try:
            conn.settimeout(10)
            conn = tls_ctx.wrap_socket(conn, server_side=True)
            conn.settimeout(None)
        except (ssl.SSLError, OSError) as e:
            print(f"[{peer}] TLS 핸드셰이크 실패 (암호화 없이 접속했거나 잘못된 클라이언트): {e}")
            conn.close()
            return
    with conn:
        try:
            msg_type, payload = recv_msg(conn)
            if password is not None:
                # 요청 내용은 아직 해석하지 않고, 비밀번호부터 확인한다 (인증 전에는 아무것도 안 해 줌)
                authenticate(conn, password)
            if msg_type == MsgType.OFFER:
                handle_upload(conn, peer, payload, out_dir)
            elif msg_type == MsgType.GET:
                handle_download(conn, peer, payload, out_dir, compress)
            elif msg_type == MsgType.LIST:
                handle_list(conn, peer, out_dir)
            elif msg_type in (MsgType.RENAME, MsgType.DELETE):
                if not allow_modify:
                    # 위험한 기능은 기본적으로 꺼 둔다 (최소 권한 원칙)
                    send_msg(conn, MsgType.RESULT, encode_result(
                        False, "이 서버는 파일 수정(이름 변경/삭제)을 허용하지 않습니다 (--allow-modify 필요)"))
                    print(f"[{peer}] {msg_type.name} 요청 거부 (--allow-modify 없음)")
                elif msg_type == MsgType.RENAME:
                    handle_rename(conn, peer, payload, out_dir)
                else:
                    handle_delete(conn, peer, payload, out_dir)
            else:
                raise ProtocolError(f"요청(OFFER, GET, LIST, RENAME, DELETE)을 기대했는데 {msg_type.name}이(가) 옴")
        except ProtocolError as e:
            print(f"[{peer}] 프로토콜 오류: {e}")
            try:
                send_msg(conn, MsgType.ERROR, str(e).encode("utf-8"))
            except OSError:
                pass
        except (ConnectionError, OSError) as e:
            # 업로드 중이었다면 .part 파일은 남겨 둡니다 → 클라이언트가 다시 오면 이어받기
            print(f"[{peer}] 연결 끊김: {e}")


def main() -> None:
    parser = argparse.ArgumentParser(description="TTP 파일 서버")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--out", default="received",
                        help="업로드 받은 파일을 저장하고, 다운로드 요청에 파일을 꺼내 주는 폴더")
    parser.add_argument("--compress", action="store_true",
                        help="다운로드할 때 조각을 압축해서 보냄 (업로드 받을 때는 압축/비압축 모두 자동 처리)")
    parser.add_argument("--tls", action="store_true", help="TLS 암호화 사용 (평문 접속은 거부)")
    parser.add_argument("--cert", default="server.crt", help="--tls 일 때 인증서 파일")
    parser.add_argument("--key", default="server.key", help="--tls 일 때 비밀키 파일")
    parser.add_argument("--password",
                        help="접속하려면 이 비밀번호가 필요하게 함 (환경변수 TTP_PASSWORD 로도 줄 수 있음. "
                             "명령어에 직접 쓰면 터미널 기록에 남습니다)")
    parser.add_argument("--allow-modify", action="store_true",
                        help="클라이언트가 파일 이름을 바꾸거나 삭제하는 것을 허용 (기본: 거부)")
    args = parser.parse_args()
    password = args.password or os.environ.get("TTP_PASSWORD") or None
    if args.allow_modify and password is None:
        print("[경고] 비밀번호 없이 --allow-modify 를 켰습니다. 접속할 수 있는 누구나 파일을 지울 수 있어요!")

    tls_ctx = None
    if args.tls:
        try:
            tls_ctx = make_tls_context(args.cert, args.key)
        except (FileNotFoundError, ssl.SSLError) as e:
            raise SystemExit(f"인증서를 불러올 수 없습니다 ({e}).\n"
                             "먼저 `python make_cert.py` 로 인증서와 키를 만드세요.")

    os.makedirs(args.out, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        if os.name == "nt":
            # Windows에서는 SO_REUSEADDR 가 "이미 쓰는 포트에 또 바인드"를 허용해 버립니다.
            # 서버 두 개가 같은 포트를 잡고 접속이 아무 쪽으로나 가는 사고를 막으려고 독점으로 잡습니다.
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # 재시작 직후 바로 같은 포트 사용
        srv.bind((args.host, args.port))
        srv.listen()
        # Windows에서는 accept()가 막혀 있는 동안 Ctrl+C가 먹히지 않습니다.
        # 1초마다 깨어나도록 타임아웃을 걸어 Ctrl+C를 바로 처리할 수 있게 합니다.
        srv.settimeout(1.0)
        print(f"TTP 서버 대기 중: {args.host}:{args.port} → '{args.out}' 폴더 사용"
              f" [{'TLS 암호화' if tls_ctx else '암호화 없음(평문)'}]"
              f" [{'비밀번호 필요' if password is not None else '비밀번호 없음'}]"
              f" [{'수정 허용' if args.allow_modify else '읽기/업로드만'}] (종료: Ctrl+C)")
        try:
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                conn.settimeout(None)  # 받은 연결은 다시 일반(블로킹) 모드로
                # 클라이언트마다 스레드 하나 → 여러 명이 동시에 보내도 OK
                threading.Thread(target=handle_client,
                                 args=(conn, addr, args.out, args.compress, tls_ctx,
                                       password, args.allow_modify),
                                 daemon=True).start()
        except KeyboardInterrupt:
            print("\n서버를 종료합니다.")


if __name__ == "__main__":
    main()
