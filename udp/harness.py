"""
한 프로그램 안에서 송신자와 수신자를 같이 돌리는 도우미 (테스트와 벤치마크가 같이 씁니다)

송신자와 수신자는 각각 localhost의 UDP 소켓을 쓰고, 각자 '내보내는' 방향에 시뮬레이터를 씌웁니다.
    송신자 → 수신자 (DATA)  : sim
    수신자 → 송신자 (ACK)   : recv_sim
"""

from __future__ import annotations

import threading

from netsim import ImpairedSocket
from rudp import make_udp_socket, send_file, serve_one


def run_transfer(src_path: str, out_dir: str, *, sim: dict | None = None,
                 recv_sim: dict | None = None, seed: int = 1, receiver_idle: float = 5.0,
                 recv_password: str | None = None, recv_encrypt: bool = False,
                 recv_fs: bool = False, offer_timeout: float = 15, **send_kwargs):
    """전송 하나를 끝까지 돌립니다. 반환: dict(ok, message, stats, received, net)"""
    rsock = make_udp_socket("127.0.0.1", 0)
    raddr = rsock.getsockname()
    r_net = ImpairedSocket(rsock, seed=seed + 1, **recv_sim) if recv_sim else rsock
    ssock = make_udp_socket("127.0.0.1", 0)
    s_net = ImpairedSocket(ssock, seed=seed, **sim) if sim else ssock

    result: dict = {}

    def receiver():
        result["received"] = serve_one(r_net, out_dir, offer_timeout=offer_timeout,
                                       idle_timeout=receiver_idle, linger=0.3,
                                       password=recv_password, encrypt=recv_encrypt, fs=recv_fs)

    t = threading.Thread(target=receiver)
    t.start()
    try:
        ok, message, stats = send_file(s_net, raddr, src_path, **send_kwargs)
    finally:
        t.join(timeout=receiver_idle + 20)
        net = dict(s_net.stats) if sim else None
        for s in (s_net, r_net):
            s.close()
    return {"ok": ok, "message": message, "stats": stats,
            "received": result.get("received"), "net": net}
