"""
병렬 전송 벤치마크: 연결 개수를 바꿔 가며 같은 파일을 보내고 속도를 비교합니다.
    python bench_parallel.py

세 가지 조건에서 재 봅니다.
  A. 같은 컴퓨터 (RTT ≈ 0)         → 연결 하나로 이미 충분. 병렬의 이득이 없음
  B. 먼 곳 (왕복 40ms, 창 64KB)    → 연결 하나는 창/RTT 에 묶임. 연결을 늘릴수록 거의 비례해서 빨라짐
  C. 먼 곳 + 회선 상한 4MB/s       → 어느 순간 회선이 가득 차서 더 늘려도 소용없음
"""

import os
import subprocess
import sys
import tempfile
import time

from slowlink import start_slowlink

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}
SERVER_PORT, LINK_PORT = 9241, 9242
SIZE = 8 * 1024 * 1024
COUNTS = (1, 2, 4, 8, 16)


def upload(src: str, n: int, port: int) -> float:
    args = [sys.executable, "client.py", src, "--port", str(port)]
    if n > 1:
        args += ["--parallel", str(n)]
    t0 = time.perf_counter()
    r = subprocess.run(args, cwd=HERE, env=ENV, capture_output=True, text=True, encoding="utf-8",
                       stdin=subprocess.DEVNULL, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(r.stdout + r.stderr)
    return time.perf_counter() - t0


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="ttp_bench_")
    src = os.path.join(tmp, "data.bin")
    with open(src, "wb") as f:
        f.write(os.urandom(SIZE))
    server = subprocess.Popen([sys.executable, "server.py", "--port", str(SERVER_PORT), "--out",
                               os.path.join(tmp, "recv")], cwd=HERE, env=ENV,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    try:
        cases = [
            ("A. 같은 컴퓨터", None),
            ("B. 먼 곳: 왕복 40ms, 창 64KB", dict(delay_ms=20, window_kb=64, rate=0)),
            ("C. 먼 곳 + 회선 4MB/s", dict(delay_ms=20, window_kb=64, rate=4 * 1024 * 1024)),
        ]
        print(f"파일 {SIZE / 1024 / 1024:.0f}MB 업로드\n")
        for title, link_opts in cases:
            link = start_slowlink(LINK_PORT, SERVER_PORT, **link_opts) if link_opts else None
            port = LINK_PORT if link else SERVER_PORT
            print(title)
            print(f"  {'연결 수':>6}{'시간(s)':>9}{'MB/s':>8}{'1개 대비':>9}")
            base = None
            for n in COUNTS:
                t = upload(src, n, port)
                base = base or t
                print(f"  {n:>6}{t:>9.2f}{SIZE / 1024 / 1024 / t:>8.2f}{base / t:>8.1f}배")
            print()
            if link:
                link.close()
    finally:
        server.terminate()


if __name__ == "__main__":
    main()
