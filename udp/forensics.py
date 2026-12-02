"""
사후 공격 도구: "오늘 패킷을 전부 저장해 두고, 나중에 비밀번호를 알아냈다면 파일을 복원할 수 있는가?"

이 도구는 전방 비밀성(forward secrecy)이 왜 필요한지 보여 주려고 만든 **공격 시연용**입니다.
공격자가 가진 것: 네트워크에서 복사해 둔 모든 패킷 + (나중에 알아낸) 비밀번호.
공격자가 못 가진 것: 통신하던 두 컴퓨터의 메모리 (거기에 있던 임시 비밀 값은 이미 사라짐).

    복원 성공 → 전방 비밀성 없음 (과거 통신이 비밀번호 하나에 달려 있음)
    복원 실패 → 전방 비밀성 있음
"""

from __future__ import annotations

import rudp
from rudp import (HEADER, HEADER_SIZE, MAGIC, NONCE_LEN, TAG_LEN, PktType, decode, derive_key,
                  enc_key, session_key)

HELLO, HELLO_ACK = 7, 8     # 전방 비밀성 핸드셰이크의 패킷 종류 (아래에서 설명)


def _parse(packets):
    """패킷에서 '길에서 누구나 볼 수 있는' 핸드셰이크 값들을 모읍니다."""
    found: dict = {}
    for raw in packets:
        if len(raw) < HEADER_SIZE + TAG_LEN:
            continue
        magic, ptype, sid, _seq, _crc = HEADER.unpack_from(raw)
        if magic != MAGIC:
            continue
        body = raw[HEADER_SIZE:-TAG_LEN]
        if ptype == PktType.OFFER and len(body) > NONCE_LEN and "ns" not in found:
            found.update(sid=sid, ns=body[:NONCE_LEN])                  # 옛 방식: OFFER 맨 앞에 Ns
        elif ptype == PktType.ACCEPT and len(body) == NONCE_LEN:
            found.update(nr=body)                                       # 옛 방식: ACCEPT 본문이 Nr
        elif ptype == HELLO and len(body) > NONCE_LEN:
            found.update(sid=sid, ns=body[:NONCE_LEN], A=body[NONCE_LEN:])
        elif ptype == HELLO_ACK and len(body) > NONCE_LEN:
            found.update(nr=body[:NONCE_LEN], B=body[NONCE_LEN:])
    return found


def candidate_keys(packets, password: str) -> list[bytes]:
    """공격자가 비밀번호와 엿본 값으로 계산해 볼 수 있는 세션 키 후보들."""
    f = _parse(packets)
    if not {"sid", "ns", "nr"} <= f.keys():
        return []
    long_key = derive_key(password)
    keys = [session_key(long_key, f["ns"], f["nr"], f["sid"])]        # 옛 공식: 비밀번호 + 길에 보인 값뿐
    if "A" in f and "B" in f and hasattr(rudp, "fs_session_key"):
        # 새 공식에는 Diffie-Hellman 공유 비밀이 들어갑니다. 공격자는 a, b 를 모르니 그 값을 모릅니다.
        # (아는 값으로 채워 넣어 보는 것이 최선: 2048비트 비밀을 추측할 수는 없음)
        keys.append(rudp.fs_session_key(long_key, 0, f["ns"], f["nr"], f["A"], f["B"], f["sid"]))
    return keys


def recover(packets, password: str) -> bytes | None:
    """저장해 둔 패킷에서 파일 내용을 복원해 봅니다. 못 풀면 None."""
    for key in candidate_keys(packets, password):
        chunks: dict[int, bytes] = {}
        for raw in packets:
            pkt = decode(raw, key, enc=enc_key(key))
            if pkt is not None and pkt.type == PktType.DATA:
                chunks[pkt.seq] = pkt.payload
        if chunks:
            return b"".join(chunks[i] for i in sorted(chunks))
    return None
