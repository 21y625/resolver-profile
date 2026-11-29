#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把中国人工验证名单合并进训练集

输入: dmoz_train.csv(10.3万条 DMOZ) + 桌面中国名单(8501条, 14类)
做法: 中国名单按 14->10 映射, 体系外类别不收, 合并输出 dmoz_train.csv
      (原 DMOZ 版先备份为 dmoz_train_dmoz_only.csv)
"""
import csv
import os
import shutil

CN_MAP = {
    "门户、搜索与社区": "社交",
    "新闻与媒体": "新闻",
    "影音与阅读": "视频",
    "游戏": "游戏",
    "电商与消费": "电商",
    "金融与支付": "金融",
    "教育与科研": "机构",
    "政务与公共服务": "机构",
    "科技、工具与互联网服务": "科技工具",
    "企业与产业": "企业",
    "生活、房产与招聘": None,
    "医疗与健康": "健康",
    "交通、出行与旅游": None,
    "体育与健身": "体育",
}

# 备份原 DMOZ 训练集
shutil.copy("dmoz_train.csv", "dmoz_train_dmoz_only.csv")

rows = list(csv.DictReader(open("dmoz_train_dmoz_only.csv", encoding="utf-8")))
print("DMOZ 训练集: %d 条" % len(rows))

# 读中国名单, 映射后合并
cn = list(csv.DictReader(
    open(r"C:\Users\zly\Desktop\域名列表\域名列表\web_cn_full.csv",
         encoding="utf-8-sig")))
n_add = n_skip = 0
for r in cn:
    cat10 = CN_MAP.get(r["category"].strip())
    if cat10 is None:
        n_skip += 1
        continue
    rows.append({"domain": r["domain"].strip(), "category": cat10})
    n_add += 1
print("中国名单: 合并 %d 条, 体系外跳过 %d 条" % (n_add, n_skip))

with open("dmoz_train.csv", "w", encoding="utf-8", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["domain", "category"])
    w.writeheader()
    w.writerows(rows)
print("合并完成: 训练集共 %d 条 -> dmoz_train.csv" % len(rows))
