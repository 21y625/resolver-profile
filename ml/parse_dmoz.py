#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""第②步: DMOZ 原始数据 -> 中文功能类别训练集

输入: dmoz_data/parsed-new.csv   (每行 "域名,类别路径", 234 万行)
输出: dmoz_train.csv              (每行 "域名,类别", 约 15 万条)

做法:
  1. 按映射表把 DMOZ 英文路径翻译成中文功能类别
  2. 丢弃不相关的(Regional 地区目录、World 非中文语言目录、未映射类别)
  3. 每类最多保留 MAX_PER_CLASS 条, 控制类别不平衡
"""
import csv
import sys

MAX_PER_CLASS = 15000  # 每个类别上限条数(电商/体育/健康等大类会被截断)

# 映射表: (路径前缀, 中文类别)。用"前缀匹配"判断, 顺序无冲突
MAPPING = [
    # 电商
    ("Top/Shopping", "电商"),
    # 游戏 (注意: Games/Gambling 赌博类故意不收)
    ("Top/Games/Video_Games", "游戏"),
    ("Top/Games/Board_Games", "游戏"),
    ("Top/Games/Roleplaying", "游戏"),
    ("Top/Games/Card_Games", "游戏"),
    # 新闻
    ("Top/News", "新闻"),
    # 金融
    ("Top/Business/Financial_Services", "金融"),
    ("Top/Business/Investing", "金融"),
    # 视频
    ("Top/Arts/Movies", "视频"),
    ("Top/Arts/Television", "视频"),
    ("Top/Arts/Video", "视频"),
    # 社交
    ("Top/Computers/Internet/Chat", "社交"),
    ("Top/Computers/Internet/On_the_Web/Online_Communities", "社交"),
    ("Top/Society/Relationships", "社交"),
    # 机构
    ("Top/Reference/Education", "机构"),
    ("Top/Society/Government", "机构"),
    # 体育
    ("Top/Sports", "体育"),
    # 健康
    ("Top/Health", "健康"),
    # 娱乐
    ("Top/Arts/Music", "娱乐"),
    ("Top/Recreation/Travel", "娱乐"),
    ("Top/Recreation/Food", "娱乐"),
    ("Top/Recreation/Autos", "娱乐"),
    # ---- 科技工具与企业: 兜底映射放最后(具体路径已在上方优先匹配) ----
    ("Top/Computers", "科技工具"),
    ("Top/Business", "企业"),
    # ---- 中文简体目录 (World/Chinese_Simplified) ----
    ("Top/World/Chinese_Simplified/商业", "电商"),
    ("Top/World/Chinese_Simplified/计算机", "游戏"),
    ("Top/World/Chinese_Simplified/新闻", "新闻"),
    ("Top/World/Chinese_Simplified/社会", "社交"),
    ("Top/World/Chinese_Simplified/参考", "机构"),
    ("Top/World/Chinese_Simplified/艺术", "视频"),
    ("Top/World/Chinese_Simplified/科学", "健康"),
    ("Top/World/Chinese_Simplified/休闲", "娱乐"),
]


def to_category(path):
    """把 DMOZ 路径翻译成中文类别, 没有匹配返回 None"""
    for prefix, cat in MAPPING:
        if path.startswith(prefix):
            return cat
    return None


def main():
    counts = {}          # 类别 -> 已收条数
    out_rows = []        # (域名, 类别)
    n_ok = n_skip = 0

    with open("dmoz_data/parsed-new.csv", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or "," not in line:
                continue
            # 域名和路径之间用第一个逗号分开(域名里不会有逗号)
            domain, _, path = line.partition(",")
            cat = to_category(path)
            if cat is None:            # 未映射(地区目录/其他语言/无关类别)
                n_skip += 1
                continue
            if counts.get(cat, 0) >= MAX_PER_CLASS:   # 该类别收满了
                n_skip += 1
                continue
            counts[cat] = counts.get(cat, 0) + 1
            out_rows.append((domain.strip(), cat))
            n_ok += 1

    with open("dmoz_train.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["domain", "category"])
        w.writerows(out_rows)

    print("映射完成: 收下 %d 条, 丢弃 %d 条" % (n_ok, n_skip))
    print("各类别数量:")
    for cat, n in sorted(counts.items(), key=lambda x: -x[1]):
        print("  %s: %d" % (cat, n))


if __name__ == "__main__":
    main()
