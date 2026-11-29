#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""① 自动词根挖掘 v2: 子串频次法

原理: DMOZ 域名主干唯一, 挖"主干"挖不到; 改为挖"子串"——
      体育类多个域名含 foot/sport/fifa 等片段, 类内高频且类间低频的
      子串就是该类的品牌/主题词根。
做法: 每类域名提取注册域主干内 4-10 字符小写子串, 统计频次,
      保留 类内频次>=5 且 集中度>=0.7 的子串。
输出: auto_kw.txt
"""
import csv
from collections import defaultdict

PSL = {"com", "net", "org", "edu", "gov", "io", "co", "cn", "de", "ru",
       "jp", "fr", "it", "nl", "uk", "us", "info", "biz", "xyz", "top",
       "tv", "cc", "me", "site", "online", "live", "app", "dev"}
PSL2 = {"co.uk", "com.cn", "com.br", "co.jp", "com.au", "org.cn",
        "gov.cn", "edu.cn", "net.cn", "com.hk", "com.tw"}
STOP = {"www", "http", "https", "html", "index", "home", "main",
        "page", "web", "site", "online", "com", "net", "org"}


def stem(d):
    """注册域主干"""
    labels = [x for x in d.split(".") if x and x != "www"]
    if len(labels) >= 3 and ".".join(labels[-2:]) in PSL2:
        return labels[-3].lower()
    if labels and labels[-1] in PSL:
        return labels[-2].lower() if len(labels) >= 2 else ""
    return labels[-1].lower() if labels else ""


def substrings(s, lo=4, hi=10):
    """主干内所有 4-10 字符子串(去重, 一个域名内同一子串只计一次)"""
    seen = set()
    for i in range(len(s)):
        for j in range(i + lo, min(i + hi, len(s)) + 1):
            seen.add(s[i:j])
    return seen


def main():
    # 第一遍: 统计子串的类内频次与总频次
    per_cat = defaultdict(lambda: defaultdict(int))
    total = defaultdict(int)
    with open("dmoz_train.csv", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            s = stem(row["domain"])
            if not s or len(s) < 4:
                continue
            for sub in substrings(s):
                per_cat[row["category"]][sub] += 1
                total[sub] += 1

    # 第二遍: 筛选高区分度子串
    lines = []
    n_all = 0
    for cat in sorted(per_cat):
        kws = []
        for sub, c in per_cat[cat].items():
            if sub in STOP:
                continue
            if c >= 5 and c / total[sub] >= 0.7:
                kws.append((c, sub))
        kws.sort(reverse=True)
        top = [s for _, s in kws[:60]]
        n_all += len(top)
        lines.append('%s: "%s"' % (cat, '", "'.join(top)))
    lines.insert(0, "# 自动挖掘子串词根: 共 %d 个 (类内频次>=5, 集中度>=0.7)" % n_all)
    open("auto_kw.txt", "w", encoding="utf-8").write("\n".join(lines))
    print("挖掘完成: %d 个词根 -> auto_kw.txt" % n_all)


if __name__ == "__main__":
    main()
