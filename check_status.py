#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""运行状态检查: 汇总 OUTDIR 全部解析器按天的 探测数/命中数/超时数

用法: python3 check_status.py OUTDIR
输出: 每天一行的 probes/hits/tmo/hit%, 用于判断数据质量
      (tmo 占比持续上升说明部分解析器失联/限流, 分析时剔除高 tmo 解析器)
"""
import glob
import os
import struct
import sys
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
                probes = array("H")
                probes.frombytes(blk[4:4 + 2 * n])
                hits = array("H")
                hits.frombytes(blk[4 + 2 * n:4 + 4 * n])
                tmo = array("H")
                tmo.frombytes(blk[4 + 4 * n:4 + 6 * n])
                yield day, sum(probes), sum(hits), sum(tmo)


rows = {}
for day, p, h, t in scan(sys.argv[1] if len(sys.argv) > 1 else "out"):
    r = rows.setdefault(day, [0, 0, 0])
    r[0] += p
    r[1] += h
    r[2] += t
print("day        probes      hits    tmo    hit%")
for day in sorted(rows):
    p, h, t = rows[day]
    print("%d  %10d  %8d  %6d  %.2f%%" % (day, p, h, t, 100.0 * h / p if p else 0))
