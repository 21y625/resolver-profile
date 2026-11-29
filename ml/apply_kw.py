#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把自动挖掘的词根合并进 train_classifier.py 和 portrait.py 的词根表

1. 读 auto_kw.txt, 每类过滤重叠词根(被更长词根包含的去掉)
2. 与现有词根合并去重
3. 正则替换两个文件中对应类别的词根列表
"""
import re

# ---- 1. 解析挖掘词根 ----
mined = {}
for line in open("auto_kw.txt", encoding="utf-8"):
    if not line.startswith(("视频", "电商", "游戏", "新闻", "金融",
                            "社交", "机构", "体育", "健康", "娱乐",
                            "科技工具", "企业")):
        continue
    cat, _, rest = line.partition(": ")
    kws = re.findall(r'"([^"]+)"', rest)
    # 过滤: 按长度降序, 保留不被已保留词根包含的
    kept = []
    for kw in sorted(kws, key=len, reverse=True):
        if not any(kw in k for k in kept):
            kept.append(kw)
    mined[cat] = kept
    print("%s: %d -> %d 个" % (cat, len(kws), len(kept)))

# ---- 2. 合并并替换两个文件 ----
for path in [r"C:\Users\zly\Downloads\1111\train_classifier.py",
             r"E:\（复现）缓存潜望镜\01_代码\05_分析查看\portrait.py"]:
    src = open(path, encoding="utf-8").read()
    for cat, kws in mined.items():
        # 提取现有词根列表(该类别行之后到 ] 之间)
        pat = re.compile(r'(%s": \[)([^\]]*)(\])' % re.escape(cat))
        m = pat.search(src)
        if not m:
            print("  未找到 %s 在 %s" % (cat, path))
            continue
        old = re.findall(r'"([^"]+)"', m.group(2))
        merged = list(dict.fromkeys(old + kws))   # 去重保序
        new_list = ", ".join('"%s"' % k for k in merged)
        src = pat.sub(lambda mm: mm.group(1) + new_list + mm.group(3),
                      src, count=1)
    open(path, "w", encoding="utf-8").write(src)
    print("已更新: %s" % path)
print("完成")
