"""
벤치마크: 같은 파일을 여러 방식·여러 네트워크 조건으로 보내 속도를 비교합니다.
    python bench.py
"""

import os
import random
import tempfile

from harness import run_transfer

SIZE = 2_000_000

# (설명, run_transfer 옵션)
CASES = [
    ("Stop-and-Wait, 지연 5ms",          dict(window=1,   sim={"delay": 0.005}, recv_sim={"delay": 0.005})),
    ("윈도우 8,  지연 5ms",              dict(window=8,   sim={"delay": 0.005}, recv_sim={"delay": 0.005})),
    ("윈도우 64, 지연 5ms",              dict(window=64,  sim={"delay": 0.005}, recv_sim={"delay": 0.005})),
    ("윈도우 64, 손실 5%",               dict(window=64,  sim={"loss": 0.05, "delay": 0.005}, recv_sim={"delay": 0.005})),
    ("윈도우 64, 손실 15%",              dict(window=64,  sim={"loss": 0.15, "delay": 0.005}, recv_sim={"delay": 0.005})),
    ("병목 2MB/s, 윈도우 256 (혼잡제어 X)", dict(window=256, sim={"rate": 2_000_000, "queue": 20, "delay": 0.005}, recv_sim={"delay": 0.005})),
    ("병목 2MB/s, 윈도우 256 + 혼잡제어",   dict(window=256, cc=True, sim={"rate": 2_000_000, "queue": 20, "delay": 0.005}, recv_sim={"delay": 0.005})),
]


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="rudp_bench_")
    src = os.path.join(tmp, "data.bin")
    with open(src, "wb") as f:
        f.write(random.Random(1).randbytes(SIZE))
    print(f"파일 {SIZE:,}바이트\n")
    print(f"{'조건':<38}{'시간(s)':>8}{'MB/s':>8}{'재전송':>9}{'버려진 패킷':>12}")
    for i, (name, opts) in enumerate(CASES):
        r = run_transfer(src, os.path.join(tmp, f"o{i}"), seed=7, **opts)
        st, net = r["stats"], r["net"]
        lost = (net["dropped_loss"] + net["dropped_queue"]) if net else 0
        flag = "" if r["ok"] else "  (실패)"
        print(f"{name:<38}{st.elapsed:>8.2f}{st.goodput_mbs:>8.2f}{st.retransmit_pct:>8.1f}%{lost:>12}{flag}")


if __name__ == "__main__":
    main()
