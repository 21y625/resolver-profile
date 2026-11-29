#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段④(修正版)名单合并: 各黑名单 -> 统一 malicious_domains.csv

对应论文5.4.1 黑名单编制(简化版: 无 VirusTotal 交叉验证, 见 README 偏差说明)
输出: domain,category,n_sources
类别: malware / spam / phishing / adult / tracker / gambling / fakenews

用法: python3 phase4b_merge.py urlhaus.csv stevenblack.txt cybercrime.txt openphish.txt out.csv
"""
import csv
import sys
from urllib.parse import urlparse

SB_CAT = [
    ("gambl", "gambling"), ("casino", "gambling"),
    ("porn", "adult"), ("adult", "adult"), ("xxx", "adult"),
    ("fake", "fakenews"),
    ("track", "tracker"), (" ads", "tracker"), ("adware", "tracker"),
]


def host_of(u):
    u = u.strip().strip('"')
    if not u.lower().startswith("http"):
        return u.lower().split("/")[0].split(":")[0]
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def merge(urlhaus, sb, cyber, openph, out):
    doms = {}

    def add(d, cat):
        d = d.strip().strip(".").lower()
        if d and len(d) < 253 and d.count(".") >= 1 and not d.startswith("0.0.0.0"):
            e = doms.setdefault(d, {"cats": set(), "n": 0})
            e["n"] += 1
            e["cats"].add(cat)

    with open(urlhaus, encoding="utf-8", errors="ignore") as f:
        for row in csv.reader(f):
            if len(row) > 2 and row[2] and row[2] != "url":
                h = host_of(row[2])
                if h:
                    add(h, "malware")
    for ln in open(sb, encoding="utf-8", errors="ignore"):
        if ln.startswith("0.0.0.0"):
            p = ln.split()
            if len(p) >= 2 and p[1] != "localhost":
                cmt = ln.lower().split("#", 1)[1] if "#" in ln else ""
                cat = "malware"
                for kw, c in SB_CAT:
                    if kw in cmt:
                        cat = c
                        break
                add(p[1], cat)
    for ln in open(cyber, encoding="utf-8", errors="ignore"):
        p = ln.split("\t")
        h = host_of(p[1] if len(p) > 1 else p[0])
        if h:
            add(h, "malware")
    for ln in open(openph, encoding="utf-8", errors="ignore"):
        h = host_of(ln)
        if h:
            add(h, "phishing")

    with open(out, "w", encoding="utf-8") as f:
        f.write("domain,category,n_sources\n")
        for d in sorted(doms):
            e = doms[d]
            cats = [c for c in e["cats"] if c != "malware"]
            cat = cats[0] if cats else "malware"
            f.write("%s,%s,%d\n" % (d, cat, e["n"]))
    print("合并 %d 个域名 -> %s" % (len(doms), out))


if __name__ == "__main__":
    merge(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
