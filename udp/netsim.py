"""
네트워크 시뮬레이터: 내 컴퓨터 안(localhost)을 '나쁜 인터넷'처럼 만들어 줍니다.

localhost에서는 패킷이 거의 안 사라지고 순서도 안 바뀌어서, 재전송이 제대로 되는지 볼 수가 없습니다.
소켓을 ImpairedSocket 으로 감싸면, 그 소켓이 '보내는' 패킷에 아래 문제들이 생깁니다.

    loss     패킷이 이 확률로 사라짐 (0.05 = 5%)
    delay    편도 지연 시간(초). 왕복(RTT)은 양쪽 지연의 합
    jitter   지연에 0~jitter 초를 무작위로 더함 → 패킷 순서가 뒤바뀜(reordering)
    dup      패킷이 이 확률로 두 번 도착
    corrupt  패킷의 비트 하나가 이 확률로 뒤집힘
    rate     병목 구간의 속도(바이트/초). 0이면 무제한.
    queue    병목 앞에서 기다릴 수 있는 패킷 수. 넘치면 새 패킷을 버림(tail drop)

rate/queue 는 라우터 한 대를 흉내 냅니다.
    패킷은 rate 속도로 한 줄씩만 지나갈 수 있고, 줄이 queue 보다 길어지면 버려집니다.
    → 보내는 쪽이 너무 빨리 보내면 패킷이 사라지는데, 이것이 '혼잡'이고 혼잡 제어가 필요한 이유입니다.
"""

from __future__ import annotations

import heapq
import itertools
import random
import threading
import time

IP_UDP_OVERHEAD = 28   # IP 헤더 20 + UDP 헤더 8


class ImpairedSocket:
    def __init__(self, sock, *, loss: float = 0.0, delay: float = 0.0, jitter: float = 0.0,
                 dup: float = 0.0, corrupt: float = 0.0, rate: float = 0, queue: int = 50,
                 seed: int | None = None):
        self._sock = sock
        self.loss, self.delay, self.jitter = loss, delay, jitter
        self.dup, self.corrupt = dup, corrupt
        self.rate, self.queue = rate, queue
        self._rng = random.Random(seed)
        self._heap: list = []
        self._counter = itertools.count()
        self._cv = threading.Condition()
        self._closed = False
        self._link_free = 0.0
        self.stats = {"sent": 0, "dropped_loss": 0, "dropped_queue": 0,
                      "duplicated": 0, "corrupted": 0}
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def __getattr__(self, name):          # recvfrom, settimeout, getsockname ... 은 그대로 전달
        return getattr(self._sock, name)

    def sendto(self, data: bytes, addr) -> int:
        with self._cv:
            self.stats["sent"] += 1
            now = time.monotonic()
            if self._rng.random() < self.loss:
                self.stats["dropped_loss"] += 1
                return len(data)
            depart = now
            if self.rate:
                tx = (len(data) + IP_UDP_OVERHEAD) / self.rate    # 이 패킷이 회선을 차지하는 시간
                start = max(now, self._link_free)                  # 앞 패킷이 다 지나가야 내 차례
                if (start - now) / tx >= self.queue:               # 줄에 이미 queue개 이상 서 있음
                    self.stats["dropped_queue"] += 1
                    return len(data)
                self._link_free = start + tx
                depart = self._link_free
            copies = 2 if self._rng.random() < self.dup else 1
            if copies == 2:
                self.stats["duplicated"] += 1
            for i in range(copies):
                pkt = data
                if self._rng.random() < self.corrupt:
                    buf = bytearray(pkt)
                    buf[self._rng.randrange(len(buf))] ^= 1 << self._rng.randrange(8)
                    pkt = bytes(buf)
                    self.stats["corrupted"] += 1
                when = depart + self.delay + self._rng.uniform(0, self.jitter) + i * 0.001
                heapq.heappush(self._heap, (when, next(self._counter), pkt, addr))
            self._cv.notify()
        return len(data)

    def _run(self) -> None:
        """예약된 시각이 된 패킷을 진짜 소켓으로 내보내는 배달 스레드"""
        with self._cv:
            while not self._closed:
                if not self._heap:
                    self._cv.wait()
                    continue
                when = self._heap[0][0]
                now = time.monotonic()
                if when > now:
                    self._cv.wait(when - now)
                    continue
                _, _, pkt, addr = heapq.heappop(self._heap)
                try:
                    self._sock.sendto(pkt, addr)
                except OSError:
                    pass

    def close(self) -> None:
        with self._cv:
            self._closed = True
            self._cv.notify()
        self._thread.join(timeout=1)
        self._sock.close()
