#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段④(修正版)分析: γ/α -> S/W/Score -> 恶意域名流行度 + 国家/ASN 威胁地图
对应论文式5.4(S) 5.5(W) 5.6(Score) 与 5.4.4 威胁分析
分析窗口: 2026-10-12 ~ 2026-10-21 整 10 天 (与论文 10 天测量期一致)
剔除: tmo 占比 > 50% 的解析器 (运行期失联/限流)

用法: python3 phase4b_analyze.py out_g2 out_g1 lists_enriched out_analysis
依赖: pip3 install maxminddb
"""
import glob
import math
from datetime import date
import os
import struct
import sys
from array import array

D1, D2 = 20261031, 20261109   # 分析窗口(含)
NDAYS = 10                     # 总探测天数(α 分母)
TMO_CUT = 0.5                  # 解析器超时占比剔除阈值
CATS = ["malware", "spam", "phishing", "adult", "tracker", "gambling", "fakenews"]


def read_bin(path):
    """读 res_<ip>.bin, 返回 {dom_idx: [probes, hits, tmo, hitdays, day_probes, day_hits]}
    前四项为窗口内聚合; day_* 为按天明细(长度 NDAYS, 索引=day-D1)。
    γ 按论文定义取每日命中率再平均(v2 修正: v1 用 10 天聚合比值, 非日粒度)。"""
    with open(path, "rb") as f:
        b = f.read(17)
        if len(b) < 17 or b[:4] != b"CP4B":
            return None
        _, _, _, n, nd = struct.unpack("=4sBIII", b)
        size = 4 + 6 * n
        out = {i: [0, 0, 0, 0, [0] * NDAYS, [0] * NDAYS] for i in range(n)}
        for k in range(nd):
            f.seek(17 + k * size)
            blk = f.read(size)
            if len(blk) < size or blk[:4] == b"\0" * 4:
                continue
            day, = struct.unpack("=I", blk[:4])
            if day == 0 or not (D1 <= day <= D2):
                continue
            probes = array("H")
            probes.frombytes(blk[4:4 + 2 * n])
            hits = array("H")
            hits.frombytes(blk[4 + 2 * n:4 + 4 * n])
            tmo = array("H")
            tmo.frombytes(blk[4 + 4 * n:4 + 6 * n])
            dk = (date(day // 10000, day // 100 % 100, day % 100)
                  - date(D1 // 10000, D1 // 100 % 100, D1 % 100)).days
            for i in range(n):
                out[i][0] += probes[i]
                out[i][1] += hits[i]
                out[i][2] += tmo[i]
                out[i][4][dk] = probes[i]
                out[i][5][dk] = hits[i]
                if hits[i]:
                    out[i][3] += 1
        return out


def load_list(fn):
    rows = []
    for ln in open(fn, encoding="utf-8", errors="ignore"):
        p = ln.strip().split(",")
        if len(p) >= 3 and p[0].isdigit():
            rows.append(p)
    return rows


def make_geo():
    import maxminddb
    asn_db = maxminddb.open_database("/opt/geolite/GeoLite2-ASN.mmdb")
    ctry_db = maxminddb.open_database("/opt/geolite/dbip-country-lite.mmdb")

    def geo(ip):
        r = asn_db.get(ip) or {}
        asn = r.get("autonomous_system_number", "?")
        org = r.get("autonomous_system_organization", "?")
        c = (ctry_db.get(ip) or {}).get("country") or {}
        return c.get("iso_code", "?"), asn, org

    return geo


def resolver_scores(fn, mal, ben):
    """返回 (S, W, tr, malsq, hit); 文件坏/无数据返回 None
    S: {cat: 风险评分}; W: 解析器权重; tr: tmo占比; malsq: {dom_idx: sqrt(γ·α)}; hit: 命中的恶意域名idx
    """
    d = read_bin(fn)
    if d is None:
        return None
    tot_p = sum(v[0] for v in d.values())
    if tot_p == 0:
        return None
    tr = sum(v[2] for v in d.values()) / tot_p

    def sq(idx):
        v = d.get(idx)
        if not v or v[0] == 0:
            return 0.0
        # γ = 每日缓存命中率的日均值(论文定义"日缓存命中率", 论文未披露多日
        # 合并方式, 取日均值; 有探测的天才计入)
        gsum, gcnt = 0.0, 0
        for p, h in zip(v[4], v[5]):
            if p > 0:
                gsum += h / p
                gcnt += 1
        if gcnt == 0:
            return 0.0
        return math.sqrt((gsum / gcnt) * (v[3] / NDAYS))

    # W: 良性域名, r = r_ordinal(探测列表排名, 排名低权重高), 按 TTL 组 p_g 加权
    bsum, bcnt = {}, {}
    for row in ben:
        idx = int(row[0]) - 1
        g = int(row[2])
        bcnt[g] = bcnt.get(g, 0) + 1
        s = sq(idx)
        if s > 0:
            bsum[g] = bsum.get(g, 0.0) + int(row[4]) * s
    tot_b = len(ben)
    W = sum((bcnt[g] / tot_b) * bsum.get(g, 0.0) for g in bcnt)

    # S: 恶意域名, 按类别单独评估, 组内求和后按 p_g(组占该类比例)加权
    msum, pcnt = {}, {}
    malsq, hit = {}, set()
    for row in mal:
        idx = int(row[0]) - 1
        g = int(row[2])
        cat = row[3]
        pcnt[(cat, g)] = pcnt.get((cat, g), 0) + 1
        s = sq(idx)
        if s > 0:
            msum[(cat, g)] = msum.get((cat, g), 0.0) + s
            malsq[idx] = s
            hit.add(idx)
    S = {}
    for cat in CATS:
        tot_c = sum(n for (c, _), n in pcnt.items() if c == cat)
        if tot_c == 0:
            S[cat] = 0.0
            continue
        S[cat] = sum((pcnt[(cat, g)] / tot_c) * msum.get((cat, g), 0.0)
                     for g in {g2 for (c, g2) in pcnt if c == cat})
    return S, W, tr, malsq, hit


def main():
    out_g2, out_g1, enrich, outdir = sys.argv[1:5]
    os.makedirs(outdir, exist_ok=True)
    mal = load_list(os.path.join(enrich, "domains_g2_mal_cat.csv"))
    ben2 = load_list(os.path.join(enrich, "domains_g2_benign_rank.csv"))
    ben1 = load_list(os.path.join(enrich, "domains_g1_benign_rank.csv"))
    mal_by_idx = {int(r[0]) - 1: r for r in mal}
    print("列表: 恶意 %d | g2良性 %d | g1良性 %d" % (len(mal), len(ben2), len(ben1)),
          flush=True)
    geo = make_geo()

    # ---- g2 主组 ----
    rows, skipped, bad = [], 0, 0
    dom_agg, dom_hit = {}, {}   # 域名级: 聚合得分 ΣW·√(γα), 命中解析器数
    ctry, asns = {}, {}
    for fn in sorted(glob.glob(os.path.join(out_g2, "res_*.bin"))):
        ip = os.path.basename(fn)[4:-4]
        r = resolver_scores(fn, mal, ben2)
        if r is None:
            bad += 1
            continue
        S, W, tr, malsq, hit = r
        if tr > TMO_CUT:
            skipped += 1
            continue
        cc, asn, org = geo(ip)
        rows.append([ip, cc, asn, org, W, tr] + [S[c] for c in CATS])
        for idx, s in malsq.items():
            dom_agg[idx] = dom_agg.get(idx, 0.0) + W * s
            dom_hit[idx] = dom_hit.get(idx, 0) + 1
        score = W * sum(S.values())
        c = ctry.setdefault(cc, {"n": 0, "score": 0.0, "hits": set(),
                                 "cat": {x: 0.0 for x in CATS}})
        c["n"] += 1
        c["score"] += score
        c["hits"] |= hit
        for x in CATS:
            c["cat"][x] += W * S[x]
        a = asns.setdefault(asn, {"org": org, "n": 0, "score": 0.0, "hits": set()})
        a["n"] += 1
        a["score"] += score
        a["hits"] |= hit
    n_ok = len(rows)
    print("g2: 有效 %d | tmo剔除 %d | 文件损坏 %d" % (n_ok, skipped, bad),
          flush=True)

    # 输出1: 解析器级
    with open(os.path.join(outdir, "resolvers_g2.csv"), "w") as f:
        f.write("ip,country,asn,asn_org,W,tmo_ratio,%s\n"
                % ",".join("S_" + c for c in CATS))
        for ip, cc, asn, org, W, tr, *Ss in sorted(rows, key=lambda r: -r[4]):
            f.write('%s,%s,%s,"%s",%.6f,%.4f' % (ip, cc, asn, org, W, tr)
                    + "".join(",%.6f" % s for s in Ss) + "\n")

    # 输出2: 类别流行度 Score = Σ_j S_j^c * W_j (式5.6)
    cat_score = {}
    for k, c in enumerate(CATS):
        cat_score[c] = sum(r[4] * r[6 + k] for r in rows)
    with open(os.path.join(outdir, "category_score.csv"), "w") as f:
        f.write("category,score\n")
        for c in sorted(CATS, key=lambda x: -cat_score[x]):
            f.write("%s,%.6f\n" % (c, cat_score[c]))

    # 输出3: 域名级流行度排名 (恶意)
    with open(os.path.join(outdir, "domains_g2_mal.csv"), "w") as f:
        f.write("id,domain,category,group,hit_resolvers,agg_score\n")
        for idx in sorted(dom_agg, key=lambda i: -dom_agg[i]):
            r = mal_by_idx[idx]
            f.write("%s,%s,%s,%s,%d,%.6f\n"
                    % (r[0], r[1], r[3], r[2], dom_hit[idx], dom_agg[idx]))

    # 输出4/5: 国家/ASN 威胁地图
    with open(os.path.join(outdir, "threat_country.csv"), "w") as f:
        f.write("country,n_resolvers,total_score,hit_domains,%s\n"
                % ",".join("score_" + c for c in CATS))
        for cc in sorted(ctry, key=lambda x: -ctry[x]["score"]):
            e = ctry[cc]
            f.write("%s,%d,%.6f,%d" % (cc, e["n"], e["score"], len(e["hits"]))
                    + "".join(",%.6f" % e["cat"][x] for x in CATS) + "\n")
    with open(os.path.join(outdir, "threat_asn.csv"), "w") as f:
        f.write("asn,org,n_resolvers,total_score,hit_domains\n")
        for asn in sorted(asns, key=lambda x: -asns[x]["score"]):
            e = asns[asn]
            f.write('%s,"%s",%d,%.6f,%d\n'
                    % (asn, e["org"], e["n"], e["score"], len(e["hits"])))

    # ---- g1 验证组 (仅良性, 算 W 与数据质量) ----
    rows1, skip1 = [], 0
    for fn in sorted(glob.glob(os.path.join(out_g1, "res_*.bin"))):
        ip = os.path.basename(fn)[4:-4]
        r = resolver_scores(fn, [], ben1)
        if r is None:
            continue
        _, W, tr, _, _ = r
        if tr > TMO_CUT:
            skip1 += 1
            continue
        cc, asn, org = geo(ip)
        rows1.append((ip, cc, asn, org, W, tr))
    with open(os.path.join(outdir, "resolvers_g1.csv"), "w") as f:
        f.write("ip,country,asn,asn_org,W,tmo_ratio\n")
        for ip, cc, asn, org, W, tr in sorted(rows1, key=lambda r: -r[4]):
            f.write('%s,%s,%s,"%s",%.6f,%.4f\n' % (ip, cc, asn, org, W, tr))

    # ---- 摘要 ----
    lines = []
    lines.append("========== 阶段④ 分析摘要 ==========")
    lines.append("窗口: %d ~ %d (%d 天) | g2 有效解析器 %d (剔除 %d)" % (
        D1, D2, NDAYS, n_ok, skipped))
    lines.append("g1 有效 %d (剔除 %d)" % (len(rows1), skip1))
    lines.append("---- 各类恶意域名流行度 Score (式5.6) ----")
    for c in sorted(CATS, key=lambda x: -cat_score[x]):
        lines.append("  %-10s %.6f" % (c, cat_score[c]))
    lines.append("---- 流行度 Top 15 恶意域名 ----")
    for k, idx in enumerate(sorted(dom_agg, key=lambda i: -dom_agg[i])[:15]):
        r = mal_by_idx[idx]
        lines.append("  %2d. %-35s [%s] 命中解析器 %d" % (
            k + 1, r[1], r[3], dom_hit[idx]))
    lines.append("---- 威胁地图 Top 10 国家 ----")
    for k, cc in enumerate(sorted(ctry, key=lambda x: -ctry[x]["score"])[:10]):
        e = ctry[cc]
        lines.append("  %2d. %-4s 解析器 %4d  得分 %.4f  命中域名 %d" % (
            k + 1, cc, e["n"], e["score"], len(e["hits"])))
    lines.append("---- 威胁地图 Top 10 ASN ----")
    for k, asn in enumerate(sorted(asns, key=lambda x: -asns[x]["score"])[:10]):
        e = asns[asn]
        lines.append("  %2d. AS%-7s %-40s 解析器 %3d  得分 %.4f" % (
            k + 1, asn, e["org"][:40], e["n"], e["score"]))
    lines.append("输出目录: %s" % outdir)
    summary = "\n".join(lines)
    print(summary)
    with open(os.path.join(outdir, "summary.txt"), "w") as f:
        f.write(summary + "\n")


if __name__ == "__main__":
    main()
