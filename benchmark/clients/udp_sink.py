#!/usr/bin/env python3
"""UDP sink for benchmark/metrics-matrix.sh.

Runs in the endpoint namespace (bench-ep), counts datagrams, prints one JSON
object when it is told to stop (SIGTERM/SIGINT) or when --duration expires.
"""

import argparse
import json
import signal
import socket
import sys
import time

stop = False


def on_stop(_sig, _frm):
    global stop
    stop = True


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=9100)
    p.add_argument("--duration", type=float, default=0, help="0 = until signalled")
    a = p.parse_args()

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(("0.0.0.0", a.port))
    s.settimeout(0.25)

    pkts = nbytes = 0
    sizes = {}
    t0 = time.perf_counter()
    deadline = t0 + a.duration if a.duration > 0 else None
    while not stop:
        if deadline is not None and time.perf_counter() >= deadline:
            break
        try:
            data = s.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            continue
        pkts += 1
        nbytes += len(data)
        sizes[len(data)] = sizes.get(len(data), 0) + 1
    dt = time.perf_counter() - t0
    s.close()
    print(
        json.dumps(
            {
                "received": pkts,
                "bytes": nbytes,
                "elapsed_s": round(dt, 3),
                "pps": round(pkts / dt, 1) if dt > 0 else 0,
                "sizes": sizes,
            }
        )
    )


if __name__ == "__main__":
    main()
