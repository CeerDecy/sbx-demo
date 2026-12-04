#!/usr/bin/env python3
"""Traffic client for benchmark/metrics-matrix.sh.

Run it inside the sandbox's network namespace (`nsenter -t <pid> -n`) so the
packets cross the same TC hooks a sandbox's own traffic does while the gVisor
userspace stack and the `runsc exec` startup cost stay out of the numbers.

Modes:
  rr     sequential TCP connect + tiny HTTP round trips, per-request latency
  bulk   one connection, read N MiB, discarded (throughput / per-packet cost)
  conc   N simultaneous TCP connections held open for a while
  udp    UDP datagrams of --size bytes, optionally paced to --pps

Every mode prints one JSON object on stdout.
"""

import argparse
import json
import socket
import sys
import threading
import time

TINY_REQ = b"GET /tiny HTTP/1.0\r\n\r\n"


def percentiles(vals_ms):
    if not vals_ms:
        return {}
    s = sorted(vals_ms)
    n = len(s)

    def at(p):
        return round(s[min(n - 1, max(0, int(round(p / 100.0 * (n - 1)))))], 3)

    return {
        "count": n,
        "min_ms": round(s[0], 3),
        "p50_ms": at(50),
        "p90_ms": at(90),
        "p99_ms": at(99),
        "p999_ms": at(99.9),
        "max_ms": round(s[-1], 3),
        "avg_ms": round(sum(s) / n, 3),
    }


def http_round_trip(host, port, timeout):
    """Connect, send one tiny GET, read to EOF. Returns (ms, bytes)."""
    t0 = time.perf_counter()
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.sendall(TINY_REQ)
        got = 0
        while True:
            b = s.recv(65536)
            if not b:
                break
            got += len(b)
    finally:
        s.close()
    return (time.perf_counter() - t0) * 1000.0, got


def mode_rr(a):
    lat = []
    errors = 0
    t_start = time.perf_counter()
    for _ in range(a.count):
        try:
            ms, _got = http_round_trip(a.host, a.port, a.timeout)
            lat.append(ms)
        except Exception:
            errors += 1
    wall = time.perf_counter() - t_start
    out = percentiles(lat)
    out.update(
        {
            "mode": "rr",
            "errors": errors,
            "wall_s": round(wall, 3),
            "req_per_sec": round(len(lat) / wall, 1) if wall > 0 else 0,
        }
    )
    return out


def mode_bulk(a):
    want = int(a.mib * 1024 * 1024)
    t0 = time.perf_counter()
    s = socket.create_connection((a.host, a.port), timeout=a.timeout)
    got = 0
    try:
        while got < want:
            b = s.recv(1 << 20)
            if not b:
                break
            got += len(b)
    finally:
        s.close()
    dt = time.perf_counter() - t0
    return {
        "mode": "bulk",
        "bytes": got,
        "elapsed_s": round(dt, 4),
        "mbps": round(got * 8 / dt / 1e6, 1) if dt > 0 else 0,
    }


def mode_conc(a):
    """Open --count connections at once, hold them for --hold seconds."""
    ok = 0
    fail = 0
    lock = threading.Lock()
    ready = threading.Barrier(a.count + 1) if a.count <= 2048 else None
    socks = []

    def worker(i):
        nonlocal ok, fail
        try:
            s = socket.create_connection((a.host, a.port), timeout=a.timeout)
            with lock:
                socks.append(s)
                ok += 1
        except Exception:
            with lock:
                fail += 1
        finally:
            if ready is not None:
                try:
                    ready.wait()
                except Exception:
                    pass

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(a.count)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    if ready is not None:
        try:
            ready.wait(timeout=a.timeout)
        except Exception:
            pass
    opened_s = time.perf_counter() - t0
    time.sleep(a.hold)
    for s in socks:
        try:
            s.close()
        except Exception:
            pass
    for t in threads:
        t.join(timeout=a.timeout)
    return {
        "mode": "conc",
        "requested": a.count,
        "opened": ok,
        "failed": fail,
        "open_s": round(opened_s, 3),
        "hold_s": a.hold,
    }


def mode_udp(a):
    """Flood --size byte datagrams for --duration seconds.

    --pps 0 means as fast as this interpreter can go; that number is the
    generator's own ceiling, not the datapath's.
    """
    payload = b"x" * a.size
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((a.host, a.port))
    sent = bytes_sent = 0
    t_end = time.perf_counter() + a.duration
    period = (1.0 / a.pps) if a.pps > 0 else 0.0
    next_at = time.perf_counter()
    t0 = time.perf_counter()
    while True:
        now = time.perf_counter()
        if now >= t_end:
            break
        if period:
            next_at += period
            if next_at > now:
                time.sleep(next_at - now)
        try:
            s.send(payload)
            sent += 1
            bytes_sent += len(payload)
        except OSError:
            # veth queue full: count it, keep the same wall clock
            pass
    dt = time.perf_counter() - t0
    s.close()
    return {
        "mode": "udp",
        "size": a.size,
        "duration_s": round(dt, 3),
        "sent": sent,
        "bytes": bytes_sent,
        "pps": round(sent / dt, 1) if dt > 0 else 0,
        "target_pps": a.pps,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["rr", "bulk", "conc", "udp"])
    p.add_argument("--host", default="192.168.100.2")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--count", type=int, default=1000)
    p.add_argument("--mib", type=float, default=64)
    p.add_argument("--size", type=int, default=64)
    p.add_argument("--duration", type=float, default=5)
    p.add_argument("--pps", type=float, default=0)
    p.add_argument("--hold", type=float, default=3)
    p.add_argument("--timeout", type=float, default=10)
    a = p.parse_args()

    fn = {"rr": mode_rr, "bulk": mode_bulk, "conc": mode_conc, "udp": mode_udp}[a.mode]
    try:
        print(json.dumps(fn(a)))
    except Exception as e:
        print(json.dumps({"mode": a.mode, "error": f"{type(e).__name__}: {e}"}))
        sys.exit(1)


if __name__ == "__main__":
    main()
