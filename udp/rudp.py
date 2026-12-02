"""
RUDP (Reliable UDP) - UDP 위에서 신뢰성 있게 파일을 보내는 프로토콜

UDP는 '편지 한 통'을 던져 주는 게 전부입니다. 도착하는지, 순서대로 오는지, 몇 번 오는지 보장하지 않습니다.
TCP가 대신 해 주던 일을 여기서 직접 합니다.

    TCP가 해 주던 일        여기서 만든 것
    ----------------------  ---------------------------------------------
    메시지 경계가 없음       (UDP는 패킷 단위라 그대로 둠)
    순서 보장               순서 번호(seq) + 받는 쪽 재조립 버퍼
    손실 복구               ACK + 시간 초과(RTO) 재전송
    파이프라이닝            슬라이딩 윈도우 (Selective Repeat)
    적당한 타임아웃         RTT 측정으로 RTO 자동 조절 (RFC 6298, Karn 알고리즘)
    네트워크 혼잡 대응       혼잡 제어 (slow start, 절반으로 줄이기)
    연결 시작/종료          OFFER-ACCEPT, FIN-FIN_ACK
    데이터 손상 검출        패킷마다 CRC32 + 마지막에 파일 전체 SHA-256

패킷 구조 (15바이트 헤더 + 페이로드)
    +------+------+-----------+-----------+-----------+----------------+
    | 'RU' | type | sid (u32) | seq (u32) | crc (u32) | payload ...    |
    +------+------+-----------+-----------+-----------+----------------+
    sid: 전송 세션 번호. 늦게 도착한 옛 패킷이나 다른 전송의 패킷을 걸러 냅니다.
    crc: 헤더(crc 칸은 0으로 놓고)와 페이로드의 CRC32. 틀리면 그 패킷은 없는 셈 칩니다.

패킷 종류
    OFFER   S→  "이 파일 보낼게요" (크기, SHA-256, 윈도우 크기, 조각 크기, 이름)
    ACCEPT  →C  "받을 준비 됐어요"
    DATA    S→  seq번째 조각
    ACK     →C  "seq번째 받았어요" + 누적 확인(cum: 0~cum-1번은 전부 받았어요)
    FIN     S→  "다 보냈어요"
    FIN_ACK →C  "전부 받았고 검증 결과는 이래요"
"""

from __future__ import annotations

import hashlib
import functools
import hmac
import math
import os
import random
import secrets
import socket
import struct
import time
import zlib
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b"RU"
HEADER = struct.Struct("!2sBIII")   # magic, type, sid, seq, crc
HEADER_SIZE = HEADER.size           # 15

# 조각 크기: 이더넷 MTU(1500) - IP(20) - UDP(8) - 우리 헤더(15) = 1457 이하여야 IP 단편화가 안 생깁니다.
# 여유를 두고 1200을 기본으로 씁니다. (단편화되면 조각 하나만 잃어도 전체가 사라져 손실이 커집니다)
DEFAULT_PAYLOAD = 1200
MAX_PAYLOAD = 1400
MAX_WINDOW = 4096
MAX_FILE_SIZE = 1 << 40
MAX_NAME_LEN = 255
TAG_LEN = 16      # HMAC-SHA256을 앞 16바이트(128비트)로 줄여서 패킷마다 붙임
NONCE_LEN = 16    # 핸드셰이크 난수 (Ns, Nr)
NONCE_PKT = 8     # 암호화한 패킷마다 앞에 붙는 nonce


class PktType(IntEnum):
    HELLO = 7        # S→  (전방 비밀성) "내 공개값 A 예요" + 난수 Ns. 태그(비밀번호 키)
    HELLO_ACK = 8    # →C  (전방 비밀성) "내 공개값 B 예요" + 난수 Nr. 태그(비밀번호 키, Ns·A 포함)
    OFFER = 1
    ACCEPT = 2
    DATA = 3
    ACK = 4
    FIN = 5
    FIN_ACK = 6


class TransferError(Exception):
    """전송이 끝내 실패했을 때"""


@dataclass
class Packet:
    type: PktType
    sid: int
    seq: int
    payload: bytes


# ---------------------------------------------------------------- 패킷 만들기 / 읽기

def _tag(key: bytes, extra: bytes, body: bytes) -> bytes:
    return hmac.new(key, extra + body, hashlib.sha256).digest()[:TAG_LEN]


def _direction(ptype: PktType) -> bytes:
    """어느 쪽이 보낸 패킷인지. 같은 키로 양방향이 같은 키스트림을 쓰는 사고를 막으려고 키스트림에 섞습니다."""
    return b"S" if ptype in (PktType.OFFER, PktType.DATA, PktType.FIN) else b"R"


def _xor_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """키와 nonce로 data 길이만큼 '무작위처럼 보이는 바이트(키스트림)'를 만들어 XOR 합니다.
    같은 함수로 암호화도 복호화도 됩니다 (a XOR k XOR k = a)."""
    keystream = hashlib.shake_256(key + nonce).digest(len(data))
    n = len(data)
    return (int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")).to_bytes(n, "big")


def encode(ptype: PktType, sid: int, seq: int, payload: bytes = b"",
           key: bytes | None = None, extra: bytes = b"", enc: bytes | None = None) -> bytes:
    """key가 있으면 맨 끝에 HMAC 태그(16바이트)를 붙입니다. extra는 태그 계산에만 섞는 값(전송되지 않음).

    enc(암호화 키)가 있으면 페이로드를 암호화합니다. 순서는 '암호화 → 그 결과에 태그' (Encrypt-then-MAC):
    받는 쪽이 복호화하기 전에 태그부터 확인하므로, 위조된 데이터는 복호화 단계까지 오지도 못합니다.
    """
    if enc:
        nonce = os.urandom(NONCE_PKT)       # 패킷마다 새로 뽑는 값: 같은 키스트림을 두 번 쓰지 않으려고
        payload = nonce + _xor_stream(enc, _direction(ptype) + nonce, payload)
    crc = zlib.crc32(HEADER.pack(MAGIC, ptype, sid, seq, 0) + payload)
    raw = HEADER.pack(MAGIC, ptype, sid, seq, crc) + payload
    return raw + _tag(key, extra, raw) if key else raw


def decode(raw: bytes, key: bytes | None = None, extra: bytes = b"",
           enc: bytes | None = None) -> Packet | None:
    """올바른 패킷이면 Packet, 아니면 None.

    TCP 위의 프로토콜과 달리 여기서는 '이상한 패킷이 오는 것'이 정상입니다 (손상, 다른 프로그램, 공격).
    그래서 예외를 던지지 않고 조용히 버립니다.

    key가 있으면 HMAC 태그부터 검사합니다. 키를 모르는 사람이 만든 패킷은 여기서 전부 걸러집니다.
    (태그 비교는 compare_digest: 앞에서부터 비교하다 멈추면 걸린 시간으로 태그를 알아낼 수 있어서)
    """
    if key:
        if len(raw) < HEADER_SIZE + TAG_LEN:
            return None
        raw, tag = raw[:-TAG_LEN], raw[-TAG_LEN:]
        if not hmac.compare_digest(tag, _tag(key, extra, raw)):
            return None
    if len(raw) < HEADER_SIZE:
        return None
    magic, raw_type, sid, seq, crc = HEADER.unpack_from(raw)
    if magic != MAGIC:
        return None
    payload = raw[HEADER_SIZE:]
    if zlib.crc32(HEADER.pack(magic, raw_type, sid, seq, 0) + payload) != crc:
        return None
    try:
        ptype = PktType(raw_type)
    except ValueError:
        return None
    if enc:
        if len(payload) < NONCE_PKT:
            return None
        nonce, body = payload[:NONCE_PKT], payload[NONCE_PKT:]
        payload = _xor_stream(enc, _direction(ptype) + nonce, body)
    return Packet(ptype, sid, seq, payload)


# OFFER 페이로드: [파일 크기 u64][SHA-256 32바이트][윈도우 크기 u16][조각 크기 u16][파일 이름 UTF-8]
_OFFER = struct.Struct("!Q32sHH")


def encode_offer(size: int, digest: bytes, window: int, psize: int, name: str) -> bytes:
    return _OFFER.pack(size, digest, window, psize) + name.encode("utf-8")


def safe_filename(name: str) -> str:
    """상대가 준 이름에서 경로를 제거합니다 ('../../x' 같은 공격 방지)."""
    safe = os.path.basename(name.replace("\\", "/"))
    if safe in ("", ".", "..") or safe.endswith(".part"):
        raise ValueError("잘못된 파일 이름")
    return safe


def decode_offer(payload: bytes) -> tuple[int, bytes, int, int, str]:
    """OFFER 페이로드를 읽고 값 범위를 검사합니다. 이상하면 ValueError."""
    if len(payload) <= _OFFER.size:
        raise ValueError("OFFER가 너무 짧음")
    size, digest, window, psize = _OFFER.unpack_from(payload)
    name_bytes = payload[_OFFER.size:]
    if not (1 <= window <= MAX_WINDOW and 1 <= psize <= MAX_PAYLOAD
            and size <= MAX_FILE_SIZE and len(name_bytes) <= MAX_NAME_LEN):
        raise ValueError("OFFER 값이 범위를 벗어남")
    return size, digest, window, psize, safe_filename(name_bytes.decode("utf-8"))


# ---------------------------------------------------------------- 인증 키
#
#   비밀번호 ──PBKDF2──▶ 장기 키 K   (OFFER/ACCEPT 인증에만 씀)
#   송신자 난수 Ns, 수신자 난수 Nr, 세션 번호 sid
#   세션 키 Ks = HMAC(K, Ns + Nr + sid)   ← 전송마다 새로 만들어지므로 예전 패킷을 재생해도 통하지 않음
#
#   OFFER   : 태그(K)           "비밀번호를 아는 송신자"
#   ACCEPT  : 태그(K, Ns 포함)  "비밀번호를 알고, 방금 내 OFFER를 본 수신자"  (상호 인증)
#   나머지  : 태그(Ks)          "이 전송의 당사자가 보낸 패킷, 바뀌지 않았음"

def derive_key(password: str) -> bytes:
    return _derive_key(password)


@functools.lru_cache(maxsize=8)
def _derive_key(password: str) -> bytes:
    # 일부러 느린 함수(10만 번 반복): 패킷을 엿본 사람이 비밀번호를 무차별로 대입해 보는 속도를 늦춤
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), b"rudp-v1", 100_000)


def session_key(long_key: bytes, ns: bytes, nr: bytes, sid: int) -> bytes:
    return hmac.new(long_key, b"session" + ns + nr + struct.pack("!I", sid), hashlib.sha256).digest()


def enc_key(skey: bytes) -> bytes:
    """암호화용 키. 인증용 키(Ks)와 '다른 키'를 쓰는 것이 원칙이라 한 번 더 파생합니다(키 분리)."""
    return hmac.new(skey, b"encrypt", hashlib.sha256).digest()


def offer_enc_key(long_key: bytes, ns: bytes) -> bytes:
    """OFFER 본문(파일 이름·크기·해시)을 가리는 키. 아직 세션 키가 없는 시점이라 장기 키와 Ns로 만듭니다."""
    return hmac.new(long_key, b"offer-enc" + ns, hashlib.sha256).digest()


# ---------------------------------------------------------------- 전방 비밀성: Diffie-Hellman
#
# 지금까지의 세션 키는 '비밀번호 + 길에 보인 값(Ns, Nr, sid)'만으로 계산됩니다. 그래서 도청자가
# 패킷을 전부 저장해 뒀다가 나중에 비밀번호를 알아내면 과거 전송을 전부 풀 수 있습니다 (forensics.py).
#
# Diffie-Hellman: 각자 비밀 숫자(a, b)를 만들고 '공개값'만 교환해도 같은 공유 비밀이 만들어집니다.
#     송신자: A = g^a mod p 를 보냄          수신자: B = g^b mod p 를 보냄
#     송신자: B^a = g^(ab)                   수신자: A^b = g^(ab)        ← 같은 값
# 도청자는 A, B를 봐도 a, b를 알 수 없습니다 (이산로그 문제). 그리고 a, b는 전송이 끝나면 '버립니다'.
# 비밀번호를 나중에 알아내도 이미 사라진 a, b는 복원할 수 없으니 공유 비밀도 알 수 없습니다.
# 공개값은 비밀번호 키로 인증해서, 중간에서 A·B를 바꿔치기하는 중간자 공격을 막습니다.
#
# 그룹: RFC 3526 의 2048비트 'MODP 그룹 14'. p 와 (p-1)/2 가 모두 소수인 '안전 소수'입니다.
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A0879"
    "8E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B"
    "0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA4836"
    "1C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804"
    "F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6"
    "955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
DH_G = 2
DH_Q = (DH_P - 1) // 2          # g 가 만드는 부분군의 크기
DH_BYTES = 256                  # 공개값을 보낼 때의 크기 (2048비트)


def dh_generate() -> tuple[int, bytes]:
    """임시 비밀 a 와 공개값 A 를 만듭니다. a 는 256비트면 충분합니다 (2048비트 그룹에서 ~128비트 보안)."""
    a = secrets.randbits(256) | (1 << 255)
    return a, pow(DH_G, a, DH_P).to_bytes(DH_BYTES, "big")


def dh_shared(peer_public: bytes, a: int) -> int:
    """상대의 공개값으로 공유 비밀을 계산합니다. 상대가 보낸 값은 믿지 않고 검사합니다.

    1 이나 p-1 같은 값을 보내면 공유 비밀이 뻔해집니다. 올바른 값은 g 가 만드는 부분군의 원소
    (y^q mod p == 1) 이므로 그것까지 확인합니다.
    """
    if len(peer_public) != DH_BYTES:
        raise ValueError("DH 공개값의 크기가 잘못됨")
    y = int.from_bytes(peer_public, "big")
    if not 2 <= y <= DH_P - 2 or pow(y, DH_Q, DH_P) != 1:
        raise ValueError("DH 공개값이 올바르지 않음")
    return pow(y, a, DH_P)


def fs_session_key(long_key: bytes, secret: int, ns: bytes, nr: bytes, a_pub: bytes, b_pub: bytes,
                   sid: int) -> bytes:
    """전방 비밀성 세션 키. DH 공유 비밀(secret)이 들어가는 것이 옛 공식과의 차이입니다.
    비밀번호 키(long_key)도 섞는 이유: 공유 비밀만으로는 '누구와' 키를 만들었는지 알 수 없기 때문."""
    material = (b"fs-session" + secret.to_bytes(DH_BYTES, "big") + ns + nr + a_pub + b_pub
                + struct.pack("!I", sid))
    return hmac.new(long_key, material, hashlib.sha256).digest()


def file_sha256(path: str) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1024 * 1024):
            h.update(block)
    return h.digest()


# ---------------------------------------------------------------- 소켓 도우미

def make_udp_socket(host: str = "0.0.0.0", port: int = 0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # 수신 버퍼를 키웁니다. 기본값(Windows는 약 64KB)이면 윈도우만큼 한꺼번에 도착한 패킷이 넘쳐서,
    # 네트워크가 멀쩡해도 운영체제가 패킷을 버립니다. (UDP에는 흐름 제어가 없어서 생기는 일)
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass
    sock.bind((host, port))
    if os.name == "nt":
        # Windows 전용 함정: 닫힌 포트로 UDP를 보내면 돌아온 ICMP 오류 때문에 '다음 recvfrom'이
        # ConnectionResetError 로 터집니다. 이 동작을 끕니다. (안 꺼져도 아래 코드가 따로 무시합니다)
        try:
            import ctypes
            SIO_UDP_CONNRESET = 0x9800000C
            returned = ctypes.c_ulong(0)
            flag = ctypes.c_ulong(0)
            ctypes.windll.ws2_32.WSAIoctl(
                ctypes.c_size_t(sock.fileno()), SIO_UDP_CONNRESET,
                ctypes.byref(flag), 4, None, 0, ctypes.byref(returned), None, None)
        except Exception:
            pass
    return sock


def _recv(sock, timeout: float):
    """timeout 초 동안 기다려 패킷 하나를 받습니다. (바이트, 보낸 주소) 또는 None."""
    sock.settimeout(timeout if timeout > 0 else 0)
    try:
        return sock.recvfrom(4096)
    except (socket.timeout, TimeoutError, BlockingIOError):
        return None
    except ConnectionResetError:
        time.sleep(0.001)  # 상대 포트가 아직 닫혀 있음. 조금 쉬고 다시 시도
        return None


def _wait_for(sock, sid: int, types: set, timeout: float, key: bytes | None = None,
              extra: bytes = b"", enc: bytes | None = None) -> Packet | None:
    """timeout 안에 (내 세션의, 원하는 종류의) 패킷이 오면 돌려줍니다."""
    end = time.monotonic() + timeout
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            return None
        got = _recv(sock, remaining)
        if got is None:
            continue
        pkt = decode(got[0], key, extra, enc)
        if pkt and pkt.sid == sid and pkt.type in types:
            return pkt


# ---------------------------------------------------------------- RTT 측정 → 재전송 타이머(RTO)

class RttEstimator:
    """왕복 시간(RTT)을 재서 재전송 대기 시간(RTO)을 정합니다. (RFC 6298)

    RTO가 너무 짧으면 멀쩡히 오고 있는 패킷을 또 보내 낭비하고,
    너무 길면 손실을 늦게 알아채 느려집니다. 그래서 네트워크 상태에 맞춰 계속 조절합니다.

        SRTT   = 평균 RTT (최근 값에 1/8 만큼만 반영)
        RTTVAR = RTT의 흔들림 정도
        RTO    = SRTT + 4 * RTTVAR     ← 평균보다 '흔들림의 4배' 만큼 여유를 둠
    """

    def __init__(self, min_rto: float, max_rto: float, initial: float = 0.5):
        self.min_rto, self.max_rto = min_rto, max_rto
        self.srtt: float | None = None
        self.rttvar = 0.0
        self.rto = initial

    def sample(self, rtt: float) -> None:
        if self.srtt is None:
            self.srtt, self.rttvar = rtt, rtt / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - rtt)
            self.srtt = 0.875 * self.srtt + 0.125 * rtt
        self.rto = min(max(self.srtt + 4 * self.rttvar, self.min_rto), self.max_rto)

    def backoff(self) -> None:
        """시간 초과가 나면 RTO를 두 배로 (지수 백오프). 혼잡한 망에 재전송을 더 퍼붓지 않으려고."""
        self.rto = min(self.rto * 2, self.max_rto)


@dataclass
class SendStats:
    bytes: int = 0
    packets: int = 0            # 파일을 나눈 조각 수
    data_sent: int = 0          # DATA를 실제로 내보낸 횟수 (재전송 포함)
    retransmits: int = 0        # 그중 재전송
    timeouts: int = 0           # 시간 초과 발생 횟수
    handshake_attempts: int = 0
    elapsed: float = 0.0
    window: int = 0
    psize: int = 0
    srtt: float | None = None
    rto: float = 0.0
    max_cwnd: float = 0.0

    @property
    def goodput_mbs(self) -> float:
        """실제로 상대에게 전달된 '파일 내용' 기준 속도 (MB/s)"""
        return self.bytes / self.elapsed / 1_000_000 if self.elapsed > 0 else 0.0

    @property
    def retransmit_pct(self) -> float:
        return self.retransmits * 100 / max(self.packets, 1)


@dataclass
class _InFlight:
    seq: int
    pkt: bytes
    sent_at: float
    deadline: float
    retries: int = 0


# ---------------------------------------------------------------- 보내는 쪽

def send_file(sock, addr, path: str, *, window: int = 32, cc: bool = False,
              psize: int = DEFAULT_PAYLOAD, min_rto: float = 0.05, max_rto: float = 2.0,
              handshake_tries: int = 8, handshake_wait: float = 0.5, fin_tries: int = 10,
              max_retries: int = 30, progress=None, password: str | None = None,
              encrypt: bool = False, fs: bool = False):
    """파일을 addr 로 보냅니다. 반환: (성공 여부, 메시지, SendStats)

    window: 슬라이딩 윈도우 크기 = 'ACK 없이 한꺼번에 날려 둘 수 있는 패킷 수'.
            1이면 Stop-and-Wait(하나 보내고 ACK 올 때까지 멈춤).
    cc:     True면 혼잡 제어. 윈도우를 1에서 시작해 손실 없으면 키우고, 손실이 나면 줄입니다.
    """
    if not 1 <= window <= MAX_WINDOW:
        raise ValueError("window 범위 오류")
    if not 1 <= psize <= MAX_PAYLOAD:
        raise ValueError("psize 범위 오류")
    size = os.path.getsize(path)
    digest = file_sha256(path)
    total = math.ceil(size / psize)
    sid = random.getrandbits(32) or 1
    st = SendStats(bytes=size, packets=total, window=window, psize=psize)
    rtt = RttEstimator(min_rto, max_rto)
    start = time.monotonic()

    # 1) 핸드셰이크: OFFER → ACCEPT. 둘 중 어느 쪽이 사라져도 OFFER를 다시 보내면 됩니다.
    if encrypt and not password:
        raise ValueError("암호화에는 비밀번호가 필요합니다 (키를 비밀번호에서 만들기 때문)")
    if fs and not encrypt:
        raise ValueError("전방 비밀성은 암호화와 함께 써야 의미가 있습니다 (encrypt=True 필요)")
    long_key = derive_key(password) if password else None
    skey = ekey = None                           # 세션 키, 암호화 키 (비밀번호를 쓸 때만)
    ns = os.urandom(NONCE_LEN) if password else b""
    offer_body = encode_offer(size, digest, window, psize, os.path.basename(path))
    wait = handshake_wait
    fail_hint = " 비밀번호가 수신 쪽과 같은지도 확인하세요." if password else ""
    if fs:
        # 1-a) HELLO → HELLO_ACK: Diffie-Hellman 공개값 교환. 공개값은 비밀번호 키로 인증됩니다.
        a, a_pub = dh_generate()
        hello = encode(PktType.HELLO, sid, 0, ns + a_pub, key=long_key)
        for attempt in range(handshake_tries):
            t0 = time.monotonic()
            sock.sendto(hello, addr)
            reply = _wait_for(sock, sid, {PktType.HELLO_ACK}, wait, key=long_key, extra=ns + a_pub)
            if reply and len(reply.payload) == NONCE_LEN + DH_BYTES:
                nr, b_pub = reply.payload[:NONCE_LEN], reply.payload[NONCE_LEN:]
                try:
                    secret = dh_shared(b_pub, a)
                except ValueError as e:
                    raise TransferError(f"상대의 DH 공개값을 믿을 수 없습니다: {e}") from None
                skey = fs_session_key(long_key, secret, ns, nr, a_pub, b_pub, sid)
                ekey = enc_key(skey)
                if attempt == 0:
                    rtt.sample(time.monotonic() - t0)
                break
            wait = min(wait * 2, 3.0)
        else:
            raise TransferError(f"상대가 응답하지 않습니다 (HELLO를 {handshake_tries}번 보냈음). "
                                f"주소와 포트, 수신 프로그램이 켜져 있는지 확인하세요.{fail_hint}")
        del a, secret          # 임시 비밀 값을 버립니다. 이후로는 비밀번호를 알아도 세션 키를 만들 수 없음
        # 1-b) OFFER → ACCEPT: 이제 세션 키가 있으니 OFFER(파일 이름·크기·해시)도 암호화해서 보냅니다.
        offer = encode(PktType.OFFER, sid, 0, offer_body, key=skey, enc=ekey)
        wait = handshake_wait
        for attempt in range(handshake_tries):
            sock.sendto(offer, addr)
            if _wait_for(sock, sid, {PktType.ACCEPT}, wait, key=skey, enc=ekey):
                st.handshake_attempts = attempt + 1
                break
            wait = min(wait * 2, 3.0)
        else:
            raise TransferError(f"상대가 OFFER에 응답하지 않습니다 ({handshake_tries}번 보냈음)")
    else:
        # 1) 핸드셰이크: OFFER → ACCEPT. 둘 중 어느 쪽이 사라져도 OFFER를 다시 보내면 됩니다.
        if encrypt:
            offer_body = _xor_stream(offer_enc_key(long_key, ns), b"O", offer_body)   # 파일 이름·크기·해시도 숨김
        offer = encode(PktType.OFFER, sid, 0, ns + offer_body, key=long_key)
        for attempt in range(handshake_tries):
            t0 = time.monotonic()
            sock.sendto(offer, addr)
            accept = _wait_for(sock, sid, {PktType.ACCEPT}, wait, key=long_key, extra=ns)
            if accept and (not password or len(accept.payload) == NONCE_LEN):
                if password:
                    skey = session_key(long_key, ns, accept.payload, sid)
                    ekey = enc_key(skey) if encrypt else None
                if attempt == 0:
                    rtt.sample(time.monotonic() - t0)  # 재전송 없이 성공한 첫 왕복으로 RTT 초기값을 잡는다
                st.handshake_attempts = attempt + 1
                break
            wait = min(wait * 2, 3.0)
        else:
            raise TransferError(f"상대가 응답하지 않습니다 (OFFER를 {handshake_tries}번 보냈음). "
                                f"주소와 포트, 수신 프로그램이 켜져 있는지 확인하세요.{fail_hint}")

    # 2) 데이터: 슬라이딩 윈도우 (Selective Repeat)
    #
    #   seq:   0 1 2 3 4 5 6 7 8 9 ...
    #          [확인됨][  윈도우(W)  ]
    #          ^base   ^base+W 까지만 보낼 수 있음
    #   base = 아직 ACK를 못 받은 가장 작은 번호. ACK가 오면 창이 오른쪽으로 '미끄러집니다'.
    #   조각마다 자기 타이머를 가지고, 시간 초과된 조각'만' 다시 보냅니다.
    cwnd = 1.0 if cc else float(window)
    ssthresh = float(window)
    st.max_cwnd = cwnd
    inflight: dict[int, _InFlight] = {}   # 보냈지만 아직 ACK 못 받은 조각들
    next_seq = 0
    acked_total = 0
    first_chunk = True

    def on_ack(raw: bytes) -> None:
        nonlocal cwnd, ssthresh, acked_total
        pkt = decode(raw, skey, enc=ekey)
        if not pkt or pkt.sid != sid or pkt.type != PktType.ACK or len(pkt.payload) != 4:
            return
        cum = struct.unpack("!I", pkt.payload)[0]
        newly = 0
        p = inflight.pop(pkt.seq, None)
        if p is not None:
            newly += 1
            if p.retries == 0:
                # Karn 알고리즘: 재전송한 조각의 ACK는 '원래 것'의 답인지 '재전송한 것'의 답인지 몰라서
                # RTT 측정에 쓰지 않습니다.
                rtt.sample(time.monotonic() - p.sent_at)
        # 누적 확인: ACK 하나가 사라져도 뒤따라오는 ACK의 cum이 "거기까지는 다 받았다"고 알려 줍니다.
        if cum:
            for s in [s for s in inflight if s < cum]:
                del inflight[s]
                newly += 1
        if newly:
            acked_total += newly
            if progress:
                progress(min(acked_total * psize, size))
            if cc:
                for _ in range(newly):
                    # slow start: ACK 하나마다 +1 (한 왕복에 두 배).  혼잡 회피: 한 왕복에 +1.
                    cwnd += 1.0 if cwnd < ssthresh else 1.0 / cwnd
                cwnd = min(cwnd, float(window))
                st.max_cwnd = max(st.max_cwnd, cwnd)

    with open(path, "rb") as f:
        while next_seq < total or inflight:
            base = min(inflight) if inflight else next_seq
            eff = max(1, min(window, int(cwnd))) if cc else window

            # 창에 빈자리가 있는 만큼 새 조각을 보냅니다.
            now = time.monotonic()
            while next_seq < total and next_seq < base + eff:
                chunk = f.read(psize)
                pkt = encode(PktType.DATA, sid, next_seq, chunk, key=skey, enc=ekey)
                inflight[next_seq] = _InFlight(next_seq, pkt, now, now + rtt.rto)
                sock.sendto(pkt, addr)
                st.data_sent += 1
                next_seq += 1
            if not inflight:
                break

            # ACK를 기다립니다. 가장 급한 재전송 타이머가 울릴 때까지만.
            wait = min(p.deadline for p in inflight.values()) - time.monotonic()
            got = _recv(sock, max(wait, 0.0005)) if wait > 0 else None
            if got is not None:
                on_ack(got[0])
                for _ in range(256):          # 쌓여 있는 ACK는 한꺼번에 처리
                    more = _recv(sock, 0)
                    if more is None:
                        break
                    on_ack(more[0])

            # 시간 초과된 조각 재전송
            now = time.monotonic()
            expired = sorted((p for p in inflight.values() if p.deadline <= now),
                             key=lambda p: p.seq)
            if expired:
                st.timeouts += 1
                rtt.backoff()
                if cc:
                    # 손실 = 혼잡의 신호. 창을 절반으로 줄이고(AIMD의 'MD') 거기서부터 천천히 다시 늘립니다.
                    ssthresh = max(cwnd / 2, 2.0)
                    cwnd = ssthresh
                budget = max(1, int(cwnd)) if cc else len(expired)
                for i, p in enumerate(expired):
                    p.deadline = now + rtt.rto
                    if i >= budget:
                        continue          # 혼잡 제어 중에는 가장 오래된 것부터 창 크기만큼만 다시 보냄
                    p.retries += 1
                    if p.retries > max_retries:
                        raise TransferError(f"{p.seq}번 조각을 {max_retries}번 다시 보냈지만 "
                                            "확인을 받지 못했습니다. 연결이 끊긴 것 같습니다.")
                    p.sent_at = now
                    sock.sendto(p.pkt, addr)
                    st.data_sent += 1
                    st.retransmits += 1

    # 3) 종료: FIN → FIN_ACK
    #    FIN_ACK가 사라지면? 보내는 쪽은 "받았는지" 영영 알 수 없습니다. (Two Generals 문제)
    #    그래서 FIN을 다시 보내고, 받는 쪽은 끝난 뒤에도 잠시 남아 FIN에 계속 답해 줍니다.
    fin = encode(PktType.FIN, sid, total, key=skey, enc=ekey)
    wait = max(rtt.rto * 2, 0.2)
    reply = None
    for _ in range(fin_tries):
        sock.sendto(fin, addr)
        reply = _wait_for(sock, sid, {PktType.FIN_ACK}, wait, key=skey, enc=ekey)
        if reply:
            break
        wait = min(wait * 2, 3.0)
    st.elapsed = time.monotonic() - start
    st.srtt, st.rto = rtt.srtt, rtt.rto
    if reply is None:
        return False, ("완료 확인(FIN_ACK)을 받지 못했습니다. 파일은 도착했을 수도 있지만 "
                       "확인할 수 없습니다."), st
    ok = bool(reply.payload[:1] == b"\x01")
    return ok, reply.payload[1:].decode("utf-8", "replace"), st


# ---------------------------------------------------------------- 받는 쪽

def _fs_accept(sock, long_key: bytes, end: float | None, hello_wait: float = 10.0):
    """전방 비밀성 핸드셰이크의 받는 쪽: HELLO → (DH 계산) → HELLO_ACK → 암호화된 OFFER 기다리기.

    반환: (size, digest, window, psize, name, peer, sid, skey, ekey, accept 패킷). 시간 안에 안 오면 None.
    """
    while True:
        if end is not None and time.monotonic() >= end:
            return None
        got = _recv(sock, 0.5)
        if got is None:
            continue
        # 태그부터 확인합니다: 비밀번호를 모르는 사람은 여기서 걸러져서, 우리가 DH 계산(수 ms)을
        # 하게 만들 수 없습니다 (계산을 시키는 방식의 서비스 방해 방지).
        pkt = decode(got[0], long_key)
        if pkt is None or pkt.type != PktType.HELLO or len(pkt.payload) != NONCE_LEN + DH_BYTES:
            continue
        ns, a_pub = pkt.payload[:NONCE_LEN], pkt.payload[NONCE_LEN:]
        peer, sid = got[1], pkt.sid
        b, b_pub = dh_generate()
        try:
            secret = dh_shared(a_pub, b)
        except ValueError:
            continue                              # 이상한 공개값은 무시
        nr = os.urandom(NONCE_LEN)
        skey = fs_session_key(long_key, secret, ns, nr, a_pub, b_pub, sid)
        ekey = enc_key(skey)
        del b, secret                             # 임시 비밀 값을 버림
        hello_ack = encode(PktType.HELLO_ACK, sid, 0, nr + b_pub, key=long_key, extra=ns + a_pub)
        sock.sendto(hello_ack, peer)

        session_end = time.monotonic() + hello_wait
        while time.monotonic() < session_end:
            if end is not None and time.monotonic() >= end:
                return None
            got = _recv(sock, 0.5)
            if got is None or got[1] != peer:
                continue
            offer = decode(got[0], skey, enc=ekey)           # 세션 키로 인증·암호화된 OFFER
            if offer is not None and offer.type == PktType.OFFER and offer.sid == sid:
                try:
                    size, digest, window, psize, name = decode_offer(offer.payload)
                except (ValueError, UnicodeDecodeError):
                    continue
                accept = encode(PktType.ACCEPT, sid, 0, key=skey, enc=ekey)
                return size, digest, window, psize, name, peer, sid, skey, ekey, accept
            again = decode(got[0], long_key)
            if again is not None and again.type == PktType.HELLO and again.sid == sid:
                sock.sendto(hello_ack, peer)       # HELLO_ACK 가 사라져서 HELLO 를 다시 보낸 것


def serve_one(sock, out_dir: str, *, offer_timeout: float | None = None,
              idle_timeout: float = 10.0, linger: float = 1.5, log=None,
              password: str | None = None, encrypt: bool = False, fs: bool = False):
    """전송 하나를 받습니다. 반환: (파일 이름, 성공 여부, 메시지), OFFER가 안 오면 None.

    한 번에 한 전송만 받습니다. (여러 명을 동시에 받으려면 sid별로 상태를 따로 둬야 합니다.)
    """
    log = log or (lambda msg: None)
    os.makedirs(out_dir, exist_ok=True)
    if encrypt and not password:
        raise ValueError("암호화에는 비밀번호가 필요합니다")
    if fs and not encrypt:
        raise ValueError("전방 비밀성은 암호화와 함께 써야 의미가 있습니다 (encrypt=True 필요)")
    long_key = derive_key(password) if password else None
    end = None if offer_timeout is None else time.monotonic() + offer_timeout

    if fs:
        # 1) HELLO(DH 공개값 교환) → 암호화된 OFFER
        hs = _fs_accept(sock, long_key, end)
        if hs is None:
            return None
        size, digest, window, psize, name, peer, sid, skey, ekey, accept = hs
    else:
        # 1) OFFER 기다리기. 이상한 패킷은 무시하고 계속 기다림.
        while True:
            if end is not None and time.monotonic() >= end:
                return None
            got = _recv(sock, 0.5)       # 0.5초마다 깨어남 → Ctrl+C가 먹힘
            if got is None:
                continue
            pkt = decode(got[0], long_key)      # 비밀번호를 모르는 송신자의 OFFER는 여기서 사라짐
            if pkt is None or pkt.type != PktType.OFFER:
                continue
            ns = pkt.payload[:NONCE_LEN] if password else b""
            offer_body = pkt.payload[len(ns):]
            if encrypt:
                offer_body = _xor_stream(offer_enc_key(long_key, ns), b"O", offer_body)
            try:
                size, digest, window, psize, name = decode_offer(offer_body)
            except (ValueError, UnicodeDecodeError):
                continue
            peer = got[1]
            break

        sid = pkt.sid
        nr = os.urandom(NONCE_LEN) if password else b""
        skey = session_key(long_key, ns, nr, sid) if password else None
        ekey = enc_key(skey) if encrypt else None
        accept = encode(PktType.ACCEPT, sid, 0, nr, key=long_key, extra=ns)
    total = math.ceil(size / psize)
    final = os.path.join(out_dir, name)
    part = final + ".part"
    log(f"[{peer[0]}:{peer[1]}] '{name}' {size:,}바이트 수신 시작 (조각 {total:,}개, 윈도우 {window}"
        f"{', 인증됨' if password else ''}{', 암호화됨' if encrypt else ''}{', 전방 비밀성' if fs else ''})")
    sock.sendto(accept, peer)

    def expected_len(seq: int) -> int:
        return psize if seq < total - 1 else size - (total - 1) * psize

    rcv_base = 0                 # 0 ~ rcv_base-1 번은 전부 받아서 파일에 썼음
    buffer: dict[int, bytes] = {}  # 순서가 앞질러 도착한 조각을 임시로 보관 (재조립 버퍼)
    h = hashlib.sha256()
    last_seen = time.monotonic()
    f = open(part, "wb")
    try:
        while True:
            got = _recv(sock, 0.5)
            if got is None:
                if time.monotonic() - last_seen > idle_timeout:
                    msg = f"{idle_timeout:.0f}초 동안 아무 패킷도 오지 않아 전송을 중단했습니다"
                    log(f"[{peer[0]}:{peer[1]}] {msg}")
                    return name, False, msg
                continue
            raw, src = got
            # 비밀번호를 쓰면 OFFER는 장기 키(long_key)로, 나머지는 세션 키로 태그가 붙어 있음
            # 옛 방식: OFFER는 장기 키로, 나머지는 세션 키로. 전방 비밀성 방식: 전부 세션 키(OFFER도).
            is_offer = raw[2:3] == bytes([PktType.OFFER]) and not fs
            pkt = decode(raw, long_key if is_offer else skey, enc=None if is_offer else ekey)
            if pkt is None or src != peer or pkt.sid != sid:
                continue
            last_seen = time.monotonic()

            if pkt.type == PktType.OFFER:
                # ACCEPT가 사라져서 보내는 쪽이 OFFER를 다시 보낸 것. 같은 답(같은 Nr)을 또 해 준다.
                sock.sendto(accept, peer)
            elif pkt.type == PktType.DATA:
                seq = pkt.seq
                if seq >= total or len(pkt.payload) != expected_len(seq):
                    continue                       # 말이 안 되는 번호/길이는 버림
                if seq >= rcv_base + window:
                    continue                       # 내 창 밖 (보내는 쪽이 규칙을 어김)
                if seq >= rcv_base and seq not in buffer:
                    buffer[seq] = pkt.payload
                while rcv_base in buffer:          # 이어지는 데까지 파일에 씀
                    chunk = buffer.pop(rcv_base)
                    f.write(chunk)
                    h.update(chunk)
                    rcv_base += 1
                # 이미 받은 조각(seq < rcv_base)이 또 와도 ACK는 다시 보내 줘야 합니다.
                # (ACK가 사라져서 보내는 쪽이 재전송한 것일 수 있으니까요)
                sock.sendto(encode(PktType.ACK, sid, seq, struct.pack("!I", rcv_base), key=skey, enc=ekey), peer)
            elif pkt.type == PktType.FIN:
                if rcv_base >= total:
                    break
                # 아직 다 못 받음: 무시. 보내는 쪽은 모든 ACK를 받은 뒤에만 FIN을 보내므로 보통 오지 않음.
    finally:
        f.close()

    ok = h.digest() == digest and os.path.getsize(part) == size
    if ok:
        os.replace(part, final)
        msg = f"저장 완료: {name}"
    else:
        os.remove(part)
        msg = "SHA-256 불일치: 파일이 손상됨"
    log(f"[{peer[0]}:{peer[1]}] {msg}")
    fin_ack = encode(PktType.FIN_ACK, sid, total, bytes([1 if ok else 0]) + msg.encode("utf-8"), key=skey, enc=ekey)
    sock.sendto(fin_ack, peer)

    # 끝난 뒤에도 잠시 남아서, FIN_ACK가 사라져 FIN을 다시 보낸 송신자에게 답해 준다.
    end_linger = time.monotonic() + linger
    while time.monotonic() < end_linger:
        got = _recv(sock, min(0.1, max(end_linger - time.monotonic(), 0.001)))
        if got is None:
            continue
        pkt = decode(got[0], skey, enc=ekey)
        if pkt and pkt.sid == sid and pkt.type == PktType.FIN and got[1] == peer:
            sock.sendto(fin_ack, peer)
    return name, ok, msg
