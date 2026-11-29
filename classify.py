#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""域名功能分类 v0: 后缀 -> 功能子域名 -> 关键词 -> 未分类

用法: python classify.py 域名文件.txt
输入: 每行一个域名
输出: 屏幕打印各类别计数与占比; 同时写出 result.csv (域名,类别)
"""
import sys
from collections import Counter

# 规则一: 后缀表。只有信息量高的新顶级域才放这里 (.com/.net/.org 人人都有, 不参与)
SUFFIX_CAT = [
    (".tv", "视频"),
    (".games", "游戏"),
    (".shop", "电商"),
    (".store", "电商"),
    (".news", "新闻"),
    (".edu", "机构"),
    (".gov", "机构"),
    (".mil", "机构"),
]

# 规则二: 功能子域名表。这些标签代表"服务入口/基础设施", 不代表用户访问内容的类别
# 注意这里存的是标签名(不带点), 因为要和 split 出来的标签做相等判断
SUB_CAT = [
    ("mail", "基础设施"),
    ("smtp", "基础设施"),
    ("imap", "基础设施"),
    ("cdn", "基础设施"),
    ("static", "基础设施"),
    ("img", "基础设施"),
    ("api", "基础设施"),
]

# 规则三: 关键词表。按"标签内子串"匹配, 顺序即优先级——具体的关键词放前面, 短的放后面
# (比如 "bilibili" 在 "video" 前面, 因为 bilibili 更具体; "tv" 这种两个字母的放最后兜底)
KEYWORD_CAT = [
    # 视频
    ("bilibili", "视频"), ("iqiyi", "视频"), ("youku", "视频"),
    ("douyin", "视频"), ("kuaishou", "视频"), ("youtube", "视频"),
    ("mgtv", "视频"), ("video", "视频"), ("tv", "视频"),
    # 电商
    ("pinduoduo", "电商"), ("taobao", "电商"), ("tmall", "电商"),
    ("jingdong", "电商"), ("jd", "电商"), ("1688", "电商"),
    ("amazon", "电商"), ("ebay", "电商"), ("suning", "电商"),
    ("mall", "电商"), ("shop", "电商"),
    # 游戏
    ("mihoyo", "游戏"), ("hoyoverse", "游戏"), ("steam", "游戏"),
    ("nintendo", "游戏"), ("playstation", "游戏"), ("xbox", "游戏"),
    ("game", "游戏"),
    # 新闻
    ("toutiao", "新闻"), ("xinhuanet", "新闻"), ("people", "新闻"),
    ("ifeng", "新闻"), ("sina", "新闻"), ("sohu", "新闻"),
    ("163", "新闻"), ("cnn", "新闻"), ("bbc", "新闻"), ("news", "新闻"),
    # 金融
    ("alipay", "金融"), ("paypal", "金融"), ("icbc", "金融"),
    ("abchina", "金融"), ("ccb", "金融"), ("fund", "金融"),
    ("bank", "金融"), ("pay", "金融"),
    # 社交
    ("weixin", "社交"), ("wechat", "社交"), ("qq", "社交"),
    ("weibo", "社交"), ("douban", "社交"), ("zhihu", "社交"),
    ("tiktok", "社交"), ("facebook", "社交"), ("instagram", "社交"),
    ("twitter", "社交"), ("reddit", "社交"), ("telegram", "社交"),
    ("discord", "社交"),
]


def classify(d):
    """总入口: 后缀 -> 功能子域名 -> 关键词 -> 未分类"""
    # 规则一: 后缀
    for suf, cat in SUFFIX_CAT:
        if d.endswith(suf):
            return cat
    # 规则二: 功能子域名 (标签相等判断)
    labels = d.split(".")
    for sub, cat in SUB_CAT:
        if sub in labels:
            return cat
    # 规则三: 关键词 (标签内子串判断)
    for label in labels:
        for kw, cat in KEYWORD_CAT:
            if kw in label:
                return cat
    return "未分类"


def main():
    if len(sys.argv) < 2:
        print("用法: python classify.py 域名文件.txt")
        return
    infile = sys.argv[1]          # 命令行第一个参数 = 输入文件
    counts = Counter()            # 相当于 C++ 的 map<string,int>, 自动算个数
    rows = []                     # 存 (域名, 类别), 最后写 csv
    with open(infile, encoding="utf-8", errors="ignore") as f:
        for line in f:
            d = line.strip().lower()   # 去换行、转小写
            if not d:
                continue               # 空行跳过
            cat = classify(d)
            counts[cat] += 1
            rows.append((d, cat))
    total = sum(counts.values())
    print("%-8s %8s %7s" % ("类别", "个数", "占比"))
    for cat, n in counts.most_common():        # 按个数从多到少排
        print("%-8s %8d %6.1f%%" % (cat, n, 100.0 * n / total))
    # 写结果表 (utf-8-sig 带 BOM, Excel 打开中文不乱码)
    out = "result.csv"
    with open(out, "w", encoding="utf-8-sig") as f:
        f.write("域名,类别\n")
        for d, cat in rows:
            f.write("%s,%s\n" % (d, cat))
    print("\n已写出 %s (%d 行)" % (out, len(rows)))


if __name__ == "__main__":
    main()
