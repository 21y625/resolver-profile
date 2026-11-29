#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""探测列表补丁: 良性补Tranco排名(式5.5权重W用), 恶意补类别(式5.4按类评分用)
只读现成文件, 不改动运行中的探测。用法: python3 phase4b_enrich.py top-1m.csv lists/ lists_enriched/
"""
import os
import sys

tranco, lists, out = sys.argv[1:4]
os.makedirs(out, exist_ok=True)

rank_of = {}
for ln in open(tranco, encoding="utf-8", errors="ignore"):
    p = ln.strip().split(",")
    if len(p) == 2 and p[0].isdigit():
        rank_of.setdefault(p[1].strip().lower(), int(p[0]))
print("top-1m 载入 %d 个域名" % len(rank_of))

for fn in ("domains_g1_benign.csv", "domains_g2_benign.csv"):
    rows = []
    for ln in open(os.path.join(lists, fn), encoding="utf-8", errors="ignore"):
        p = ln.strip().split(",")
        if len(p) >= 3 and p[0].isdigit():
            d = p[1].strip().lower()
            rows.append((int(p[0]), d, int(p[2]), rank_of.get(d, -1)))
    miss = sum(1 for r in rows if r[3] < 0)
    rows = sorted(rows, key=lambda r: r[3] if r[3] > 0 else 10 ** 9)
    with open(os.path.join(out, fn.replace(".csv", "_rank.csv")), "w") as f:
        f.write("id,domain,group,rank,r_ordinal\n")
        for k, (i, d, g, r) in enumerate(rows, 1):
            f.write("%d,%s,%d,%d,%d\n" % (i, d, g, r, k))
    print("%s: %d 条, 排名缺失 %d" % (fn, len(rows), miss))

cat_of = {}
for ln in open(os.path.join(lists, "ttl_report.csv"), encoding="utf-8", errors="ignore"):
    p = ln.strip().split(",")
    if len(p) >= 2 and p[0] != "domain":
        cat_of.setdefault(p[0].strip().lower(), p[1].strip())
rows = []
for ln in open(os.path.join(lists, "domains_g2_mal.csv"), encoding="utf-8", errors="ignore"):
    p = ln.strip().split(",")
    if len(p) >= 3 and p[0].isdigit():
        d = p[1].strip().lower()
        rows.append((int(p[0]), d, int(p[2]), cat_of.get(d, "?")))
with open(os.path.join(out, "domains_g2_mal_cat.csv"), "w") as f:
    f.write("id,domain,group,category\n")
    for i, d, g, c in rows:
        f.write("%d,%s,%d,%s\n" % (i, d, g, c))
print("恶意 %d 条, 类别缺失 %d" % (len(rows), sum(1 for r in rows if r[3] == "?")))
print("完成 -> %s" % out)
