"""
TTP (Tiny Transfer Protocol) - 학습용 파일 전송 프로토콜의 공통 코드

모든 메시지는 [8바이트 헤더] + [페이로드] 형태입니다.

 0      1      2       3      4                      8
 +------+------+-------+------+----------------------+
 | 'T'  | 'T'  |Version| Type |  Payload Length (u32) |
 +------+------+-------+------+----------------------+
 |                 Payload (Length 바이트)             |
 +----------------------------------------------------+

- 바이트 순서: 네트워크 바이트 순서(빅엔디언). struct 포맷 문자열의 '!'가 이 뜻입니다.
- Magic 'TT': 엉뚱한 프로그램이 접속했을 때 바로 알아채기 위한 표식
- Version: 나중에 프로토콜을 바꿔도 구버전과 구분할 수 있게
"""

import hashlib
import hmac
import struct
from enum import IntEnum

MAGIC = b"TT"
VERSION = 1

# !  = 빅엔디언, 2s = 2바이트 문자열, B = u8, B = u8, I = u32
HEADER = struct.Struct("!2sBBI")
HEADER_SIZE = HEADER.size  # 8

CHUNK_SIZE = 256 * 1024        # DATA 메시지 하나에 담는 파일 조각 크기
MAX_PAYLOAD = 1024 * 1024      # 이보다 큰 페이로드는 거부 (메모리 폭탄 방지)
MAX_NAME_LEN = 255


class MsgType(IntEnum):
    OFFER = 1   # C→S  "이 파일 보낼게요" (크기, SHA-256, 이름)
    ACCEPT = 2  # S→C  "좋아요, 이 위치(offset)부터 보내세요" ← 이어받기의 핵심
    DATA = 3    # C→S  파일 조각
    END = 4     # C→S  "다 보냈어요"
    RESULT = 5  # S→C  최종 결과 (성공/실패 + 메시지)
    ERROR = 6   # 양방향 프로토콜 오류
    GET = 7     # C→S  "이 파일 주세요" (offset, 이름) ← 다운로드 요청
    LIST = 8    # C→S  "무슨 파일이 있나요?" (페이로드 없음)
    FILES = 9   # S→C  파일 목록 (잘림 여부, 개수, [크기, 이름] ...)
    DATA_Z = 10 # 양방향 zlib으로 압축한 파일 조각 (풀면 DATA 한 조각과 같음)
    CHALLENGE = 11  # S→C  "비밀번호를 아는지 증명하세요" (매번 새로 뽑은 무작위 숫자 16바이트)
    AUTH = 12   # C→S  증명: HMAC-SHA256(비밀번호, CHALLENGE의 숫자) 32바이트
    RENAME = 13 # C→S  이름 변경 (이전 이름, 새 이름) → 응답은 RESULT
    DELETE = 14 # C→S  파일 삭제 (이름) → 응답은 RESULT


class ProtocolError(Exception):
    """상대가 규칙을 어긴 메시지를 보냈을 때"""


# ---------------------------------------------------------------- 송수신 기본기

def recv_exact(sock, n: int) -> bytes:
    """정확히 n바이트를 받을 때까지 반복해서 recv 합니다.

    TCP는 '바이트 스트림'이라 메시지 경계가 없습니다.
    send(100바이트)를 해도 recv는 30바이트 + 70바이트로 나눠 받을 수 있습니다.
    그래서 헤더에 길이를 적고(길이 접두 프레이밍), 그만큼 꼭 채워 읽어야 합니다.
    """
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("상대가 연결을 끊었습니다")
        buf += chunk
    return bytes(buf)


def send_msg(sock, msg_type: MsgType, payload: bytes = b"") -> None:
    header = HEADER.pack(MAGIC, VERSION, msg_type, len(payload))
    sock.sendall(header + payload)


def recv_msg(sock) -> tuple[MsgType, bytes]:
    magic, version, raw_type, length = HEADER.unpack(recv_exact(sock, HEADER_SIZE))
    if magic != MAGIC:
        raise ProtocolError(f"잘못된 매직 값: {magic!r}")
    if version != VERSION:
        raise ProtocolError(f"지원하지 않는 버전: {version}")
    if length > MAX_PAYLOAD:
        raise ProtocolError(f"페이로드가 너무 큼: {length} 바이트")
    try:
        msg_type = MsgType(raw_type)
    except ValueError:
        raise ProtocolError(f"알 수 없는 메시지 타입: {raw_type}") from None
    payload = recv_exact(sock, length) if length else b""
    return msg_type, payload


# ---------------------------------------------------------------- 페이로드 인코딩

# OFFER: [파일 크기 u64][SHA-256 32바이트][파일 이름 UTF-8 ...]
_OFFER = struct.Struct("!Q32s")


def encode_offer(size: int, digest: bytes, name: str) -> bytes:
    name_bytes = name.encode("utf-8")
    if len(name_bytes) > MAX_NAME_LEN:
        raise ValueError("파일 이름이 너무 깁니다")
    return _OFFER.pack(size, digest) + name_bytes


def decode_offer(payload: bytes) -> tuple[int, bytes, str]:
    if len(payload) <= _OFFER.size:
        raise ProtocolError("OFFER 페이로드가 너무 짧음")
    size, digest = _OFFER.unpack_from(payload)
    name_bytes = payload[_OFFER.size:]
    if len(name_bytes) > MAX_NAME_LEN:
        raise ProtocolError("파일 이름이 너무 김")
    return size, digest, name_bytes.decode("utf-8")


# ACCEPT: [이어서 받을 위치 u64]
_ACCEPT = struct.Struct("!Q")


def encode_accept(offset: int) -> bytes:
    return _ACCEPT.pack(offset)


def decode_accept(payload: bytes) -> int:
    if len(payload) != _ACCEPT.size:
        raise ProtocolError("ACCEPT 페이로드 크기가 잘못됨")
    return _ACCEPT.unpack(payload)[0]

# GET: [이어서 받을 위치 u64][파일 이름 UTF-8 ...]
_GET = struct.Struct("!Q")


def encode_get(offset: int, name: str) -> bytes:
    name_bytes = name.encode("utf-8")
    if len(name_bytes) > MAX_NAME_LEN:
        raise ValueError("파일 이름이 너무 깁니다")
    return _GET.pack(offset) + name_bytes


def decode_get(payload: bytes) -> tuple[int, str]:
    if len(payload) <= _GET.size:
        raise ProtocolError("GET 페이로드가 너무 짧음")
    offset = _GET.unpack_from(payload)[0]
    name_bytes = payload[_GET.size:]
    if len(name_bytes) > MAX_NAME_LEN:
        raise ProtocolError("파일 이름이 너무 김")
    return offset, name_bytes.decode("utf-8")


# FILES: [잘림 여부 u8][개수 u32] 그리고 파일마다 [크기 u64][이름 길이 u8][이름 UTF-8]
#
# 이름 앞에 '길이'를 붙이는 이유: 목록에는 이름이 여러 개 연달아 오기 때문에
# 어디서 끝나는지 알려 줘야 합니다 (헤더의 길이 접두 프레이밍과 같은 아이디어).
_FILES_HEAD = struct.Struct("!BI")
_FILES_ENTRY = struct.Struct("!QB")


def encode_files(entries: list[tuple[str, int]]) -> bytes:
    """entries: [(이름, 크기), ...]. 페이로드가 MAX_PAYLOAD를 넘지 않는 만큼만 담고,
    다 못 담았으면 '잘림' 표시를 켭니다."""
    body = bytearray()
    count = 0
    truncated = 0
    for name, size in entries:
        name_bytes = name.encode("utf-8")
        if len(name_bytes) > MAX_NAME_LEN:
            continue  # 프로토콜 한도를 넘는 이름은 목록에서 제외
        item = _FILES_ENTRY.pack(size, len(name_bytes)) + name_bytes
        if _FILES_HEAD.size + len(body) + len(item) > MAX_PAYLOAD:
            truncated = 1
            break
        body += item
        count += 1
    return _FILES_HEAD.pack(truncated, count) + bytes(body)


def decode_files(payload: bytes) -> tuple[list[tuple[str, int]], bool]:
    if len(payload) < _FILES_HEAD.size:
        raise ProtocolError("FILES 페이로드가 너무 짧음")
    truncated, count = _FILES_HEAD.unpack_from(payload)
    pos = _FILES_HEAD.size
    entries = []
    for _ in range(count):
        if pos + _FILES_ENTRY.size > len(payload):
            raise ProtocolError("FILES 항목이 잘려 있음")
        size, name_len = _FILES_ENTRY.unpack_from(payload, pos)
        pos += _FILES_ENTRY.size
        if pos + name_len > len(payload):
            raise ProtocolError("FILES 이름이 잘려 있음")
        entries.append((payload[pos:pos + name_len].decode("utf-8"), size))
        pos += name_len
    if pos != len(payload):
        raise ProtocolError("FILES 페이로드 끝에 쓰레기 데이터가 있음")
    return entries, bool(truncated)


# RENAME: [이전 이름 길이 u8][이전 이름][새 이름]   (이름 둘이 이어 붙으므로 앞의 것에 길이를 붙임)
def encode_rename(old: str, new: str) -> bytes:
    old_b, new_b = old.encode("utf-8"), new.encode("utf-8")
    if not 0 < len(old_b) <= MAX_NAME_LEN or not 0 < len(new_b) <= MAX_NAME_LEN:
        raise ValueError("파일 이름이 비었거나 너무 깁니다")
    return bytes([len(old_b)]) + old_b + new_b


def decode_rename(payload: bytes) -> tuple[str, str]:
    if len(payload) < 3:
        raise ProtocolError("RENAME 페이로드가 너무 짧음")
    old_len = payload[0]
    old_b, new_b = payload[1:1 + old_len], payload[1 + old_len:]
    if old_len == 0 or len(old_b) != old_len or not new_b or len(new_b) > MAX_NAME_LEN:
        raise ProtocolError("RENAME 페이로드가 잘못됨")
    return old_b.decode("utf-8"), new_b.decode("utf-8")


# DELETE: [파일 이름 UTF-8 ...]
def encode_delete(name: str) -> bytes:
    name_b = name.encode("utf-8")
    if not 0 < len(name_b) <= MAX_NAME_LEN:
        raise ValueError("파일 이름이 비었거나 너무 깁니다")
    return name_b


def decode_delete(payload: bytes) -> str:
    if not 0 < len(payload) <= MAX_NAME_LEN:
        raise ProtocolError("DELETE 페이로드가 잘못됨")
    return payload.decode("utf-8")


# 비밀번호 증명 (CHALLENGE → AUTH)
#
# 비밀번호를 그대로 보내지 않습니다. 서버가 매번 새로 뽑은 무작위 숫자(nonce)를 주면,
# 클라이언트는 HMAC-SHA256(비밀번호, nonce) 값만 돌려줍니다. 서버도 같은 계산을 해서 비교합니다.
#  - 도청자가 AUTH 값을 가로채도 비밀번호는 알 수 없습니다 (해시는 거꾸로 못 돌림).
#  - 다음 접속에서는 nonce가 달라서, 가로챈 값을 다시 써도(재전송 공격) 통하지 않습니다.
# 단, 약한 비밀번호는 (nonce, 응답) 쌍을 가로챈 뒤 컴퓨터로 대입해 맞출 수 있고,
# 파일 내용은 따로 암호화되지 않으므로 중요한 데이터는 TLS와 함께 쓰세요.
NONCE_SIZE = 16


def auth_response(password: str, nonce: bytes) -> bytes:
    return hmac.new(password.encode("utf-8"), nonce, hashlib.sha256).digest()


# RESULT: [성공 여부 u8][메시지 UTF-8 ...]
def encode_result(ok: bool, message: str) -> bytes:
    return bytes([1 if ok else 0]) + message.encode("utf-8")


def decode_result(payload: bytes) -> tuple[bool, str]:
    if not payload:
        raise ProtocolError("RESULT 페이로드가 비어 있음")
    return payload[0] == 1, payload[1:].decode("utf-8", errors="replace")


# ---------------------------------------------------------------- 유틸

def file_sha256(path: str) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1024 * 1024):
            h.update(block)
    return h.digest()
