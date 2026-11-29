#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单解析器探测结果查看器 —— 查看某个解析器对每个域名的探测明细

bin 文件格式(与 phase4b_probe.py 一致):
  17 字节头(magic CP4B/ver/day0/域名数N/天数槽12) + 每日一槽(4+6N 字节)
  槽内: day(uint32) + N个探测数/N个命中数/N个超时数(uint16 数组)

用法: python3 resolver_viewer.py <OUTDIR> <解析器IP> domains1.csv [domains2.csv ...] [--csv 输出.csv]
示例: python3 resolver_viewer.py out_g2 1.2.3.4 lists2/domains_g2_benign.csv lists2/domains_g2_mal.csv
输出: 终端打印每日概览 + 有命中的域名明细(按命中次数排序); --csv 另存明细
"""
import struct
import sys
from array import array

MAGIC = b"CP4B"


def read_bin(path):
    """读 res_<ip>.bin, 返回 {域名下标: [探测, 命中, 超时, 命中天数, 按天明细]}
    与 analyze 不同: 不过滤日期窗口, 探测开始以来的每一天都计入。"""
    with open(path, "rb") as f:
        b = f.read(17)
        if len(b) < 17 or b[:4] != MAGIC:
            return None
        _, _, day0, n, nd = struct.unpack("=4sBIII", b)
        size = 4 + 6 * n
        out = {i: [0, 0, 0, 0, {}] for i in range(n)}
        for k in range(nd):
            f.seek(17 + k * size)
            blk = f.read(size)
            if len(blk) < size or blk[:4] == b"\0" * 4:
                continue
            day, = struct.unpack("=I", blk[:4])
            if day == 0:
                continue
            probes = array("H"); probes.frombytes(blk[4:4 + 2 * n])
            hits = array("H"); hits.frombytes(blk[4 + 2 * n:4 + 4 * n])
            tmo = array("H"); tmo.frombytes(blk[4 + 4 * n:4 + 6 * n])
            for i in range(n):
                out[i][0] += probes[i]
                out[i][1] += hits[i]
                out[i][2] += tmo[i]
                out[i][4][day] = (probes[i], hits[i], tmo[i])
                if hits[i]:
                    out[i][3] += 1
        return out, day0, nd


def load_domains(csvs):
    """按 id 定位拼出 [域名, 类别, TTL组] 列表, 下标即 bin 下标。
    enriched 文件可能重排序, 但 id 与 bin 下标一致, 故不能用行顺序。
    类别只认 enriched 恶意文件(lists_enriched/domains_g2_mal_cat.csv,
    第4列=类别); 其余文件第4列是 rank 等, 忽略。"""
    doms = {}
    for fn in csvs:
        has_cat = "mal_cat" in fn
        for ln in open(fn, encoding="utf-8", errors="ignore"):
            p = ln.strip().split(",")
            if len(p) >= 3 and p[0].isdigit():
                cat = p[3] if has_cat and len(p) > 3 else "-"
                doms[int(p[0])] = (p[1], cat, int(p[2]))
    return [doms.get(i + 1, ("?", "-", 0)) for i in range(max(doms))]


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__.split("\n")[5].strip())
    outdir, ip = sys.argv[1], sys.argv[2]
    args = sys.argv[3:]
    csv_out = None
    if "--csv" in args:
        i = args.index("--csv")
        csv_out = args[i + 1]
        args = args[:i] + args[i + 2:]
    doms = load_domains(args)
    if not doms:
        sys.exit("域名列表为空, 检查 csv 路径")

    r = read_bin("%s/res_%s.bin" % (outdir, ip))
    if r is None:
        sys.exit("未找到 %s/res_%s.bin (该解析器不在本组或文件损坏)" % (outdir, ip))
    data, day0, ndays = r

    tot_p = sum(v[0] for v in data.values())
    tot_h = sum(v[1] for v in data.values())
    tot_t = sum(v[2] for v in data.values())
    n_probed = sum(1 for v in data.values() if v[0] > 0)
    n_hit = sum(1 for v in data.values() if v[1] > 0)

    print("=" * 72)
    print("解析器 %s | 探测目录 %s" % (ip, outdir))
    print("=" * 72)
    print("域名总数 %d | 被探测 %d | 有缓存命中 %d" % (len(doms), n_probed, n_hit))
    print("总探测 %d | 总命中 %d | 总超时 %d | 超时占比 %.1f%%" % (
        tot_p, tot_h, tot_t, 100.0 * tot_t / tot_p if tot_p else 0.0))
    if tot_p:
        print("整体命中率 %.2f%%" % (100.0 * tot_h / tot_p))

    # 按天概览
    days = sorted({d for v in data.values() for d in v[4]})
    print("\n---- 每日概览 ----")
    print("%-10s %10s %10s %10s %8s" % ("日期", "探测", "命中", "超时", "命中率"))
    for d in days:
        p = sum(v[4].get(d, (0, 0, 0))[0] for v in data.values())
        h = sum(v[4].get(d, (0, 0, 0))[1] for v in data.values())
        t = sum(v[4].get(d, (0, 0, 0))[2] for v in data.values())
        print("%-10d %10d %10d %10d %7.1f%%" % (
            d, p, h, t, 100.0 * h / p if p else 0.0))

    # 有命中的域名明细
    rows = []
    for i, v in data.items():
        if v[1] == 0:
            continue
        d, cat, g = doms[i] if i < len(doms) else ("?", "?", 0)
        rows.append((v[1], i, d, cat, g, v[0], v[1], v[2], v[3]))
    rows.sort(reverse=True)
    print("\n---- 有缓存命中的域名 (%d 个) ----" % len(rows))
    print("%-45s %-10s %6s %8s %8s %8s %6s %8s" % (
        "域名", "类别", "TTL组", "探测", "命中", "超时", "天数", "命中率"))
    for hits, i, d, cat, g, p, h, t, hd in rows:
        print("%-45s %-10s %6d %8d %8d %8d %6d %7.1f%%" % (
            d[:45], cat, g, p, h, t, hd, 100.0 * h / p if p else 0.0))

    if csv_out:
        with open(csv_out, "w") as f:
            f.write("domain,category,group,probes,hits,timeouts,hit_days,hit_rate\n")
            for hits, i, d, cat, g, p, h, t, hd in rows:
                f.write("%s,%s,%d,%d,%d,%d,%d,%.4f\n" % (
                    d, cat, g, p, h, t, hd, h / p if p else 0.0))
        print("\n明细已导出 -> %s (%d 行)" % (csv_out, len(rows)))


if __name__ == "__main__":
    main()
