#!/usr/bin/env python3
"""Bulk-fill or drain a BPF hash map by name, to measure how the datapath
behaves once a session table holds many entries.

`bpftool map update` is one process per element, which is far too slow for a
million of them; this goes straight to the bpf(2) syscall instead. Keys and
values are built from the map's own key/value sizes, so this works for any
map with scalar keys.

  map_fill.py --map EGRESS_SESSION --count 1000000 --action fill
  map_fill.py --map EGRESS_SESSION --count 1000000 --action drain --prefix-file /tmp/k

With --action fill the keys are written to --key-file (default /tmp/<map>.keys)
so a later drain can walk exactly the same keys.
"""

import argparse
import ctypes
import json
import os
import platform
import struct
import sys
import time

# bpf(2) cmd numbers, from include/uapi/linux/bpf.h
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_OBJ_GET_INFO_BY_FD = 15
BPF_MAP_GET_FD_BY_ID = 14
BPF_MAP_UPDATE_BATCH = 26

BPF_ANY = 0


def syscall_number():
    m = platform.machine()
    return {"x86_64": 321, "aarch64": 280}.get(m)


class Attr(ctypes.Structure):
    _fields_ = [
        ("map_fd", ctypes.c_uint32),
        ("pad", ctypes.c_uint32),
        ("key", ctypes.c_uint64),
        ("value", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
    ]


class InfoAttr(ctypes.Structure):
    # struct { __u32 bpf_fd; __u32 info_len; __aligned_u64 info; }
    _fields_ = [
        ("bpf_fd", ctypes.c_uint32),
        ("info_len", ctypes.c_uint32),
        ("info", ctypes.c_uint64),
    ]


def get_info(fd, size=128):
    buf = ctypes.create_string_buffer(size)
    ia = InfoAttr()
    ia.bpf_fd = fd
    ia.info_len = size
    ia.info = ctypes.cast(buf, ctypes.c_void_p).value
    r = libc.syscall(NR_BPF, BPF_OBJ_GET_INFO_BY_FD, ctypes.byref(ia), ctypes.sizeof(ia))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return buf


libc = ctypes.CDLL(None, use_errno=True)
NR_BPF = syscall_number()


def bpf(cmd, attr):
    r = libc.syscall(NR_BPF, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def map_id_from_bpftool(name):
    import json
    import subprocess

    out = subprocess.run(
        ["bpftool", "-j", "map", "show", "name", name],
        capture_output=True, text=True, check=False)
    try:
        data = json.loads(out.stdout)
        # `map show name X` answers with one object, `map show` with a list.
        if isinstance(data, dict):
            data = [data]
        return int(data[0]["id"])
    except Exception as e:
        raise SystemExit(f"map not found: {name} ({e}; {out.stderr.strip()})")


def map_fd_by_name(name):
    """Resolve a name to an fd: bpftool gives the id, the syscall gives an fd."""
    for map_id in [map_id_from_bpftool(name)]:
        a = Attr()
        a.map_fd = map_id
        try:
            fd = bpf(BPF_MAP_GET_FD_BY_ID, a)
        except OSError:
            continue
        # read name out of bpf_map_info
        try:
            info = get_info(fd)
        except OSError:
            os.close(fd)
            continue
        # The kernel's bpf_map_info layout has shifted between versions (name
        # sits right after map_flags here, at the end elsewhere), and the id
        # already came from a name lookup, so this is only a sanity check.
        if name.encode() in info.raw:
            return fd
        os.close(fd)
    raise SystemExit(f"map not found: {name}")


def syscall_number_ok():
    if NR_BPF is None:
        raise SystemExit(f"no bpf syscall number for {platform.machine()}")


def build_key(i, size):
    """Distinct keys, 8 bytes of index then zero padding."""
    b = struct.pack("<Q", i + 1).ljust(size, b"\x00")
    return b[:size]


def build_value(size):
    # access_time is the first u64 of every session value; zero is "expired an
    # hour ago" to the daemon's sweep, which would delete the entries while we
    # measure. 0xff... keeps it far in the future.
    return b"\xff" * size


def main():
    syscall_number_ok()
    p = argparse.ArgumentParser()
    p.add_argument("--map", required=True)
    p.add_argument("--count", type=int, default=1000000)
    p.add_argument("--action", choices=["fill", "drain"], default="fill")
    p.add_argument("--key-file", default=None)
    a = p.parse_args()

    fd_info = map_fd_by_name(a.map)
    fd = fd_info

    # key/value sizes come from bpf_map_info written by the info syscall
    buf = get_info(fd)
    # struct bpf_map_info: type u32, id u32, key_size u32, value_size u32, ...
    _type, _id, key_size, value_size = struct.unpack("<IIII", buf.raw[:16])

    key_file = a.key_file or f"/tmp/{a.map}.keys"
    t0 = time.perf_counter()
    done = 0
    failed = 0

    kbuf = ctypes.create_string_buffer(key_size)
    vbuf = ctypes.create_string_buffer(value_size)

    if a.action == "fill":
        for i in range(a.count):
            k = build_key(i, key_size)
            kbuf.raw = k
            at = Attr()
            at.map_fd = fd
            at.key = ctypes.cast(kbuf, ctypes.c_void_p).value
            at.value = ctypes.cast(vbuf, ctypes.c_void_p).value
            at.flags = BPF_ANY
            try:
                bpf(BPF_MAP_UPDATE_ELEM, at)
                done += 1
            except OSError:
                failed += 1
        with open(key_file, "wb") as f:
            for i in range(a.count):
                f.write(build_key(i, key_size))
    else:
        with open(key_file, "rb") as f:
            while True:
                k = f.read(key_size)
                if len(k) < key_size:
                    break
                kbuf.raw = k
                at = Attr()
                at.map_fd = fd
                at.key = ctypes.cast(kbuf, ctypes.c_void_p).value
                try:
                    bpf(BPF_MAP_DELETE_ELEM, at)
                    done += 1
                except OSError:
                    failed += 1

    dt = time.perf_counter() - t0
    print(
        json.dumps(
            {
                "map": a.map,
                "action": a.action,
                "requested": a.count,
                "done": done,
                "failed": failed,
                "elapsed_s": round(dt, 3),
                "ops_per_sec": round(done / dt, 1) if dt > 0 else 0,
                "key_size": key_size,
                "value_size": value_size,
                "key_file": key_file,
            }
        )
    )


if __name__ == "__main__":
    main()
