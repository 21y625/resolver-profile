#!/usr/bin/env python3
# 汇总 out_g2 全部解析器按天的 探测数/命中数/超时数
import glob, os, struct, sys
from array import array

def scan(d):
    for f in glob.glob(os.path.join(d, "res_*.bin")):
        with open(f, "rb") as fh:
            b = fh.read(17)
            if len(b) < 17 or b[:4] != b"CP4B":
                continue
            _, _, day0, n, nd = struct.unpack("=4sBIII", b)
            size = 4 + 6 * n
            for k in range(nd):
                fh.seek(17 + k * size)
                blk = fh.read(size)
                if len(blk) < size or blk[:4] == b"\0" * 4:
                    continue
                day, = struct.unpack("=I", blk[:4])
                if day == 0:
                    continue
                probes = array("H"); probes.frombytes(blk[4:4 + 2 * n])
                hits = array("H"); hits.frombytes(blk[4 + 2 * n:4 + 4 * n])
                tmo = array("H"); tmo.frombytes(blk[4 + 4 * n:4 + 6 * n])
                yield day, sum(probes), sum(hits), sum(tmo)

rows = {}
for day, p, h, t in scan(sys.argv[1] if len(sys.argv) > 1 else "out_g2"):
    r = rows.setdefault(day, [0, 0, 0])
    r[0] += p; r[1] += h; r[2] += t
print("day        probes      hits    tmo    hit%")
for day in sorted(rows):
    p, h, t = rows[day]
    print("%d  %10d  %8d  %6d  %.2f%%" % (day, p, h, t, 100.0 * h / p if p else 0))
