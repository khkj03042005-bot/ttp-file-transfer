"""
파일 내용을 주고받는 공통 함수

업로드와 다운로드는 '누가 연결을 걸었나'만 다르고, 파일 내용이 오가는 부분은 똑같습니다.
그래서 그 부분을 이 파일에 모아 두고 양쪽에서 같이 씁니다.

    send_file()     파일을 DATA 조각으로 나눠 보내고 END로 마무리
    receive_file()  DATA를 .part 파일에 쓰고, END가 오면 SHA-256을 검증

              업로드                      다운로드
  보내는 쪽   클라이언트 send_file()      서버 send_file()
  받는 쪽     서버 receive_file()         클라이언트 receive_file()
"""

import os
import zlib

from protocol import (
    CHUNK_SIZE, HEADER_SIZE, MAX_PAYLOAD, MsgType, ProtocolError, file_sha256,
    recv_msg, send_msg,
)

COMPRESS_LEVEL = 1  # 1(빠름) ~ 9(작게). 전송 속도가 목적이라 가장 빠른 쪽을 씁니다


class StopTransfer(Exception):
    """진행 콜백에서 일부러 전송을 멈추고 싶을 때 (실험용: --stop-after)"""


def safe_filename(name: str) -> str:
    """상대가 보낸 파일 이름에서 '경로'를 제거합니다.

    '../../중요한폴더/x' 같은 이름으로 엉뚱한 곳에 쓰거나 읽게 하는 공격을 막습니다.
    서버와 클라이언트 모두 상대가 준 이름을 믿지 말고 이 함수를 거쳐야 합니다.
    """
    safe = os.path.basename(name.replace("\\", "/"))
    if safe in ("", ".", "..") or safe.endswith(".part"):
        raise ProtocolError("잘못된 파일 이름")
    return safe


def resume_offset(final_path: str, size: int) -> int:
    """받다 만 .part 파일이 있으면 그 크기(= 이어받을 위치), 없으면 0"""
    part_path = final_path + ".part"
    if os.path.exists(part_path):
        n = os.path.getsize(part_path)
        if n <= size:
            return n
    return 0  # 없거나, 선언된 크기보다 큰 찌꺼기면 처음부터


def inflate(payload: bytes) -> bytes:
    """DATA_Z 페이로드를 풉니다. 상대가 보낸 압축 데이터는 믿지 않습니다.

    '압축 폭탄'(수십 KB가 풀면 수십 GB가 되는 데이터)으로 메모리를 터뜨리는 공격을 막으려고
    풀린 크기를 MAX_PAYLOAD(조각 하나의 최대 크기)로 제한합니다.
    """
    d = zlib.decompressobj()
    try:
        out = d.decompress(payload, MAX_PAYLOAD + 1)
    except zlib.error as e:
        raise ProtocolError(f"압축 데이터가 잘못됨: {e}") from None
    if len(out) > MAX_PAYLOAD or d.unconsumed_tail:
        raise ProtocolError("압축을 풀면 조각 최대 크기를 넘음 (압축 폭탄 의심)")
    if not d.eof:
        raise ProtocolError("압축 데이터가 중간에 끊겨 있음")
    return out


def send_file(sock, path: str, offset: int = 0, progress=None,
              corrupt: bool = False, compress: bool = False, end: int | None = None):
    """path 파일의 offset 위치부터 끝(end가 있으면 end 위치 전)까지 DATA로 보내고 END를 보냅니다.

    end: 병렬 전송에서 '내 구간'만 보낼 때 씁니다. 없으면 파일 끝까지.

    progress(done): 조각을 보낼 때마다 호출 (done = 파일 기준 현재까지 보낸 위치)
    corrupt: 실험용. 첫 조각의 한 바이트를 일부러 망가뜨립니다.
    compress: 조각마다 zlib 압축을 시도하고, 실제로 작아진 조각만 DATA_Z로 보냅니다.
              (이미 압축된 파일은 오히려 커질 수 있으니 그런 조각은 그냥 DATA)
    반환: (원본 기준 보낸 바이트 수, DATA/DATA_Z 메시지 개수, 헤더 포함 실제로 나간 바이트 수)

    조각마다 '따로' 압축하므로 압축률은 파일 전체를 한 번에 압축할 때보다 조금 낮지만,
    어느 조각에서든 끊었다가 이어받을 수 있습니다. (스트리밍 압축은 앞 조각을 알아야 풀 수 있어서
    이어받기와 같이 쓰기 어렵습니다.)
    """
    sent = msgs = wire = 0
    with open(path, "rb") as f:
        f.seek(offset)
        while True:
            want = CHUNK_SIZE if end is None else min(CHUNK_SIZE, end - offset - sent)
            chunk = f.read(want) if want > 0 else b""
            if not chunk:
                break
            if corrupt and msgs == 0:
                chunk = bytes([chunk[0] ^ 0xFF]) + chunk[1:]
            msg_type, payload = MsgType.DATA, chunk
            if compress:
                packed = zlib.compress(chunk, COMPRESS_LEVEL)
                if len(packed) < len(chunk):
                    msg_type, payload = MsgType.DATA_Z, packed
            send_msg(sock, msg_type, payload)  # ACK를 기다리지 않고 연속 전송
            sent += len(chunk)
            wire += HEADER_SIZE + len(payload)
            msgs += 1
            if progress:
                progress(offset + sent)
    send_msg(sock, MsgType.END)
    return sent, msgs, wire


def receive_range(sock, part_path: str, start: int, length: int, progress=None) -> int:
    """파일의 [start, start+length) 구간을 END까지 받아, part_path 의 '그 위치'에 씁니다. (병렬 전송용)

    receive_file 은 파일 끝에 이어 붙이지만, 여러 연결이 서로 다른 구간을 동시에 쓰므로
    여기서는 seek 으로 자기 위치로 가서 씁니다. 같은 파일을 연결마다 따로 열기 때문에
    파일 위치(seek 값)가 서로 간섭하지 않습니다.
    구간 검증(전체 해시)은 모든 구간이 끝난 뒤 한 번만 하므로 여기서는 길이만 확인합니다.
    반환: 받은 바이트 수. 길이가 맞지 않으면 ProtocolError.
    """
    received = 0
    with open(part_path, "r+b") as f:
        f.seek(start)
        while True:
            msg_type, payload = recv_msg(sock)
            if msg_type in (MsgType.DATA, MsgType.DATA_Z):
                if msg_type == MsgType.DATA_Z:
                    payload = inflate(payload)
                if received + len(payload) > length:
                    raise ProtocolError("선언한 구간보다 많은 데이터가 옴")
                f.write(payload)
                received += len(payload)
                if progress:
                    progress(len(payload))
            elif msg_type == MsgType.END:
                break
            elif msg_type == MsgType.ERROR:
                raise ProtocolError(f"상대가 오류를 보냄: {payload.decode('utf-8', 'replace')}")
            else:
                raise ProtocolError(f"예상치 못한 메시지: {msg_type.name}")
    if received != length:
        raise ProtocolError(f"구간 크기 불일치: {received} != {length}")
    return received


def receive_file(sock, final_path: str, size: int, digest: bytes,
                 offset: int = 0, progress=None):
    """DATA를 END까지 받아 final_path + '.part'에 쓰고, 끝나면 검증합니다.

    offset: 이미 받아 둔 양. 0보다 크면 .part 파일에 이어서 씁니다.
    반환: (성공 여부, 메시지)
      - 성공: .part 를 진짜 이름으로 바꿈
      - 해시 불일치: 망가진 .part 는 삭제 (이어받기 대상에서도 제거)
    연결이 끊기면 예외가 나고 .part 는 그대로 남습니다 → 다음에 이어받기.
    """
    part_path = final_path + ".part"
    received = offset
    with open(part_path, "ab" if offset else "wb") as f:
        while True:
            msg_type, payload = recv_msg(sock)
            if msg_type in (MsgType.DATA, MsgType.DATA_Z):
                if msg_type == MsgType.DATA_Z:
                    payload = inflate(payload)  # 풀린 뒤의 크기로 아래 검사를 한다
                if received + len(payload) > size:
                    raise ProtocolError("선언한 크기보다 많은 데이터가 옴")
                f.write(payload)
                received += len(payload)
                if progress:
                    progress(received)
            elif msg_type == MsgType.END:
                break
            elif msg_type == MsgType.ERROR:
                raise ProtocolError(f"상대가 오류를 보냄: {payload.decode('utf-8', 'replace')}")
            else:
                raise ProtocolError(f"예상치 못한 메시지: {msg_type.name}")

    if received != size:
        return False, f"크기 불일치: {received} != {size}"
    if file_sha256(part_path) != digest:
        os.remove(part_path)
        return False, "SHA-256 불일치 - 파일이 손상됨"
    os.replace(part_path, final_path)
    return True, f"저장 완료: {os.path.basename(final_path)}"
