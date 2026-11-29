#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段④(修正版)探测列表生成 —— 对应论文5.4.1/5.4.3 抽样与TTL分组

组1: 100 解析器 x Tranco系统抽样1000域名(全9个TTL组)
组2: 1000 解析器 x (Tranco系统抽样10000 + 恶意<=5000按类别比例, 仅>1800s组)
TTL分组: 逐域名递归解析取权威TTL, 归入 >=TTL 的最小分组; TTL<=60 排除
约束: 每组域名数 <= 组TTL秒数(保证1次/秒轮询下探测间隔<=TTL, 论文5.4.3)

用法: python3 phase4b_setup.py f3_pass_final.csv top-1m.csv malicious_domains.csv OUTDIR [seed]
输出: resolvers_g1.csv resolvers_g2.csv domains_g1_benign.csv
      domains_g2_benign.csv domains_g2_mal.csv ttl_report.csv
"""
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import dns.resolver

GROUPS = [300, 600, 900, 1200, 1800, 3600, 7200, 10800, 14400]
BIG = [g for g in GROUPS if g > 1800]
NS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"]


def ttl_of(d):
    try:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = NS
        r.timeout = 2.0
        r.lifetime = 4.0
        ans = r.resolve(d, "A")
        for rrset in ans.response.answer:
            if rrset.rdtype == 1:
                return int(rrset.ttl)
    except Exception:
        pass
    return None


def resolve_all(doms, workers=40):
    out = {}
    with ThreadPoolExecutor(workers) as ex:
        for d, t in zip(doms, ex.map(ttl_of, doms)):
            out[d] = t
    retry = [d for d, t in out.items() if t is None]
    if retry:
        print("  TTL 重试 %d 个失败查询..." % len(retry), flush=True)
        with ThreadPoolExecutor(workers) as ex:
            for d, t in zip(retry, ex.map(ttl_of, retry)):
                out[d] = t
    return out


def group_of(ttl):
    if ttl is None or ttl <= 60:
        return None
    for g in GROUPS:
        if ttl <= g:
            return g
    return None


def tranco_sample(rank_dom, k, rng):
    """系统随机抽样: 每块(1M/k)内随机取1个排名; 不足则向后补块"""
    B = 1000000 // k
    out = []
    b = 0
    while len(out) < k:
        r = rng.randint(b * B + 1, (b + 1) * B)
        d = rank_dom.get(r)
        if d:
            out.append(d)
        b += 1
    return out


def fill(domains, ttlmap, groups, want):
    """贪心填组: 每组<=组TTL; 返回[(domain, group)]"""
    cnt = {g: 0 for g in groups}
    got = []
    for d in domains:
        if len(got) >= want:
            break
        g = group_of(ttlmap.get(d))
        if g in groups and cnt[g] < g:
            cnt[g] += 1
            got.append((d, g))
    return got


def is_ip(s):
    p = s.split(".")
    return len(p) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in p)


def main():
    resolvers_csv, tranco_csv, mal_csv, outdir = sys.argv[1:5]
    seed = int(sys.argv[5]) if len(sys.argv) > 5 else 42
    rng = random.Random(seed)
    os.makedirs(outdir, exist_ok=True)

    resolvers = [ln.strip() for ln in open(resolvers_csv, encoding="utf-8",
                                          errors="ignore")
                 if is_ip(ln.strip())]
    g1 = rng.sample(resolvers, 100)
    g2 = rng.sample(resolvers, 1000)
    open(os.path.join(outdir, "resolvers_g1.csv"), "w").write(
        "\n".join(g1) + "\n")
    open(os.path.join(outdir, "resolvers_g2.csv"), "w").write(
        "\n".join(g2) + "\n")
    print("解析器抽样: g1=100 g2=1000", flush=True)

    rank_dom = {}
    for ln in open(tranco_csv, encoding="utf-8", errors="ignore"):
        p = ln.strip().split(",")
        if len(p) == 2 and p[0].isdigit():
            rank_dom[int(p[0])] = p[1].strip().lower()
    print("Tranco 载入 %d 条" % len(rank_dom), flush=True)

    # 抽样留余量: TTL解析会损耗死域名 + 300s 组容量上限(300)挤占配额,
    # g1 需抽 ~2.5 倍余量才能凑满 1000 (v1 抽 1200 只凑出 638)。
    # g2 目标 10000。实测经公共解析器测得的 TTL>1800s 通过率仅 ~11.8%
    # (v2 抽 12000 凑出 2155, v3 抽 60000 凑出 7085; 公共解析器返回的是
    # 缓存后剩余 TTL, 阈值附近域名受缓存年龄影响), 故抽 100000;
    # 凑满 10000 后每域名每天探测 86400/15000≈5.8 次, 与论文 10000+5000
    # 环长的探测密度一致。
    doms1 = tranco_sample(rank_dom, 3000, rng)
    doms2 = tranco_sample(rank_dom, 100000, rng)
    print("Tranco 抽样 %d+%d, 解析TTL中..." % (len(doms1), len(doms2)),
          flush=True)
    ttlmap = resolve_all(doms1 + doms2)
    print("良性 TTL 解析完成", flush=True)

    g1d = fill(doms1, ttlmap, GROUPS, 1000)
    g2b = fill(doms2, ttlmap, BIG, 10000)
    print("组1良性 %d | 组2良性 %d" % (len(g1d), len(g2b)), flush=True)

    # 恶意域名: 先解析TTL, 仅保留 >1800s 组的, 按类别比例抽 <=5000
    mals = []
    for ln in open(mal_csv, encoding="utf-8", errors="ignore"):
        p = ln.strip().split(",")
        if len(p) >= 2 and p[0] != "domain":
            mals.append((p[0].strip().lower(), p[1].strip()))
    if len(mals) > 60000:   # TTL解析耗时上限: 上限6万, 论文只需<=5000可用
        mals = rng.sample(mals, 60000)
    print("恶意名单 %d 个, 解析TTL中(约10-40分钟)..." % len(mals), flush=True)
    mt = resolve_all([d for d, _ in mals])
    by_cat = {}
    for d, cat in mals:
        g = group_of(mt.get(d))
        if g in BIG:
            by_cat.setdefault(cat, []).append(d)
    total_avail = sum(len(v) for v in by_cat.values())
    want = min(5000, total_avail)
    picks = []
    for cat in sorted(by_cat):
        n = int(want * len(by_cat[cat]) / total_avail) if total_avail else 0
        if n == 0 and by_cat[cat]:
            n = 1
        picks += [(d, cat) for d in rng.sample(by_cat[cat], min(n, len(by_cat[cat])))]
    picks = picks[:want]
    print("恶意可用(>1800s组) %d | 抽取 %d" % (total_avail, len(picks)),
          flush=True)

    def write(fn, rows, id0):
        with open(os.path.join(outdir, fn), "w") as f:
            i = id0
            for d, g in rows:
                f.write("%d,%s,%d\n" % (i, d, g))
                i += 1
            return i

    write("domains_g1_benign.csv", g1d, 1)
    nid = write("domains_g2_benign.csv", g2b, 1)
    g2m = [(d, group_of(mt.get(d))) for d, cat in picks]
    write("domains_g2_mal.csv", g2m, nid)
    print("ID: g1=1..%d, g2良性=1..%d, g2恶意=%d.." % (
        len(g1d), len(g2b), nid), flush=True)
    print("组1环长 %d | 组2环长 %d (良性%d+恶意%d)" % (
        len(g1d), len(g2b) + len(g2m), len(g2b), len(g2m)), flush=True)

    with open(os.path.join(outdir, "ttl_report.csv"), "w") as f:
        f.write("domain,category,ttl,group\n")
        for d, cat in mals:
            f.write("%s,%s,%s,%s\n" % (d, cat, mt.get(d, ""),
                                       group_of(mt.get(d)) or ""))
    print("完成 -> %s" % outdir, flush=True)


if __name__ == "__main__":
    main()
