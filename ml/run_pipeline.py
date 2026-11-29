#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""完整链路: bin -> 命中提取 -> 分类明细

用法: python run_pipeline.py <IP> [输出前缀]
输出: <prefix>_分类明细.txt  (每个命中域名一行: 域名/类别/分类路径/命中/天数)
      屏幕打印汇总统计
分类路径含义:
  ML(0.xx)   = 集成模型预测, 括号内为置信度
  规则       = ML 没把握, 规则版词根/后缀命中
  基础设施    = CDN/广告/跟踪等无信息域名(规则层优先识别)
  未分类     = 以上都没命中
"""
import sys
sys.path.insert(0, r"E:\（复现）缓存潜望镜\01_代码\05_分析查看")
import portrait

IP = sys.argv[1] if len(sys.argv) > 1 else "121.101.135.1"
prefix = sys.argv[2] if len(sys.argv) > 2 else "pipeline_" + IP

# ---- 工序①: 读 bin ----
r = portrait.read_bin(portrait.ROOT + r"\03_数据\第二轮_1031-1109\探测数据\out_g2b\res_%s.bin" % IP)
if r is None:
    sys.exit("bin 未找到")
data, day0, ndays = r
doms = portrait.load_domains(
    portrait.ROOT + r"\03_数据\第二轮_1031-1109\域名列表\lists2\domains_g2_benign.csv",
    portrait.ROOT + r"\03_数据\第二轮_1031-1109\域名列表\lists2_enriched\domains_g2_mal_cat.csv")
print("工序① 读 bin: %d 个域名槽, %d 天数据" % (len(doms), ndays))

# ---- 工序②: 提取命中 ----
hits = []
for i, v in data.items():
    if v[1] > 0 and i < len(doms) and doms[i][1] == "-":
        hits.append((doms[i][0], v[1], v[3], i))
hits.sort(key=lambda x: -x[1])
print("工序② 提取命中: 良性命中域名 %d 个" % len(hits))

# ---- 工序③: 分类(三级策略, 记录路径) ----
from collections import Counter
cat_stat = Counter()
rows = []
for d, h, days, i in hits:
    if portrait.is_infra(d):
        cat, path = "基础设施", "基础设施"
    else:
        mc, conf = portrait.ml_classify(d)
        if mc is not None and conf >= portrait.ML_CONF:
            cat, path = mc, "ML(%.2f)" % conf
        else:
            rc = portrait.rule_classify(d)
            if rc != "未分类":
                cat, path = rc, "规则"
            else:
                cat, path = "未分类", "未分类"
    cat_stat[cat] += 1
    rows.append((d, cat, path, h, days))

# ---- 输出: 汇总 ----
n = len(rows)
n_cls = n - cat_stat["未分类"]
print("工序③ 分类完成: 覆盖 %d/%d = %.1f%%" % (n_cls, n, 100.0 * n_cls / n))
print("类别统计(按域名数):")
for c, k in cat_stat.most_common():
    print("  %-8s %6d" % (c, k))

# ---- 输出: 明细文件 ----
out = prefix + "_分类明细.txt"
with open(out, "w", encoding="utf-8-sig") as f:
    f.write("域名\t类别\t分类路径\t命中\t天数\n")
    for d, c, p, h, days in rows:
        f.write("%s\t%s\t%s\t%d\t%d\n" % (d, c, p, h, days))
print("明细已写出 -> %s (%d 行)" % (out, n))
