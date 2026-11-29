#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""分类器实战测试: 对带人工验证的中国域名名单(8,501 条)分类

输入:  Desktop/域名列表/域名列表/web_cn_full.csv
评估:  该名单的 14 类 -> 我们的 10 类体系映射,
       体系外的 4 类不参与准确率评估
输出:  cn_test_report.txt (分品类准确率 + 覆盖率)
"""
import csv
import sys
from collections import Counter

sys.path.insert(0, r"E:\（复现）缓存潜望镜\01_代码\05_分析查看")
import portrait  # 复用 classify_func(三级: ML -> 规则 -> 未分类)

# 14 类 -> 10 类映射; None 表示体系外(不评估准确率, 但计覆盖率)
CN_MAP = {
    "门户、搜索与社区": "社交",
    "新闻与媒体": "新闻",
    "影音与阅读": "视频",
    "游戏": "游戏",
    "电商与消费": "电商",
    "金融与支付": "金融",
    "教育与科研": "机构",
    "政务与公共服务": "机构",
    "科技、工具与互联网服务": None,
    "企业与产业": None,
    "生活、房产与招聘": None,
    "医疗与健康": "健康",
    "交通、出行与旅游": None,
    "体育与健身": "体育",
}

src = r"C:\Users\zly\Desktop\域名列表\域名列表\web_cn_full.csv"
rows = list(csv.DictReader(open(src, encoding="utf-8-sig")))
print("读入 %d 条" % len(rows))

# 逐条分类
results = []   # (域名, 站点名, 原类别, 映射类别, 预测类别)
for r in rows:
    d = r["domain"].strip()
    cat14 = r["category"].strip()
    pred = portrait.classify_func(d)
    results.append((d, r["name"], cat14, CN_MAP.get(cat14), pred))

# ---- 统计 ----
lines = []
w = lines.append
w("分类器实战测试 · 中国域名名单（8,501 条）")
w("=" * 60)

# 1. 总覆盖率(体系内 10 类): 预测非"未分类"的比例
in_sys = [x for x in results if x[3] is not None]
n_in = len(in_sys)
n_classified = sum(1 for x in in_sys if x[4] != "未分类")
w("体系内样本 %d 条 | 分类器给出类别 %d 条 | 覆盖率 %.1f%%" % (
    n_in, n_classified, 100.0 * n_classified / n_in))

# 2. 分品类准确率(只看分类器给出类别的样本)
w("")
w("分品类准确率（分类器给出类别时）:")
w("%-28s %6s %6s %8s" % ("映射类别", "样本", "已分类", "准确率"))
overall_ok = overall_n = 0
for cat10 in ["视频", "电商", "游戏", "新闻", "金融", "社交",
              "机构", "体育", "健康", "娱乐"]:
    sub = [x for x in in_sys if x[3] == cat10]
    if not sub:
        continue
    ok = sum(1 for x in sub if x[4] == cat10)
    cls = sum(1 for x in sub if x[4] != "未分类")
    overall_ok += ok
    overall_n += cls
    w("%-28s %6d %6d %7.1f%%" % (
        cat10, len(sub), cls, 100.0 * ok / cls if cls else 0))
w("%-28s %6d %6d %7.1f%%" % (
    "合计(体系内)", n_in, overall_n,
    100.0 * overall_ok / overall_n if overall_n else 0))

# 3. 混淆观察: 每个映射类别的预测分布 Top3
w("")
w("混淆观察（每类预测去向 Top3）:")
for cat10 in ["视频", "电商", "游戏", "新闻", "金融", "社交",
              "机构", "体育", "健康"]:
    sub = [x for x in in_sys if x[3] == cat10]
    preds = Counter(x[4] for x in sub)
    top = preds.most_common(3)
    w("  %-8s -> %s" % (cat10, ", ".join(
        "%s %d" % (p, n) for p, n in top)))

# 4. 抽样展示: 每类 3 个样例(域名 -> 预测)
w("")
w("抽样展示:")
for cat10 in ["视频", "电商", "游戏", "新闻", "金融", "社交", "机构", "体育", "健康"]:
    sub = [x for x in in_sys if x[3] == cat10][:5]
    w("  [%s] %s" % (cat10, "; ".join(
        "%s->%s" % (x[0], x[4]) for x in sub)))

open("cn_test_report.txt", "w", encoding="utf-8").write("\n".join(lines))
print("报告已写出 -> cn_test_report.txt")
