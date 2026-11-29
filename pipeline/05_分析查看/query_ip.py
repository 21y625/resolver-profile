#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只输 IP 查结果 —— resolver_viewer 的简化入口
自动判断该 IP 属于哪一轮探测并调用 resolver_viewer.py

用法:
  python query_ip.py              # 交互模式: 反复输入 IP 回车查看, q 退出
  python query_ip.py 1.2.3.4      # 直接查一个 IP

零依赖, 只需 Python 3; 从任意目录运行均可(路径自动定位)。
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # 01_代码/05_分析查看 -> 项目根

# 按轮次配置: (名称, bin目录, 良性列表, 恶意列表, IP名单文件)
# 每轮的探测数据与域名列表物理上放在同一轮文件夹下, 不会配错
ROUNDS = [
    ("第二轮", os.path.join("03_数据", "第二轮_1031-1109", "探测数据", "out_g2b"),
     os.path.join("03_数据", "第二轮_1031-1109", "域名列表", "lists2", "domains_g2_benign.csv"),
     os.path.join("03_数据", "第二轮_1031-1109", "域名列表", "lists2_enriched", "domains_g2_mal_cat.csv"),
     os.path.join("03_数据", "第二轮_1031-1109", "域名列表", "lists2", "resolvers_g2.csv")),
    ("第一轮", os.path.join("03_数据", "第一轮_1012-1021", "探测数据", "out_g2"),
     os.path.join("03_数据", "第一轮_1012-1021", "域名列表", "lists", "domains_g2_benign.csv"),
     os.path.join("03_数据", "第一轮_1012-1021", "域名列表", "lists_enriched", "domains_g2_mal_cat.csv"),
     os.path.join("03_数据", "第一轮_1012-1021", "域名列表", "lists", "resolvers_g2.csv")),
]


def query(ip):
    for name, binrel, benrel, malrel, lstrel in ROUNDS:
        binpath = os.path.join(ROOT, binrel, "res_" + ip + ".bin")
        if os.path.exists(binpath):
            print("[*] %s 属于%s探测（1000 台解析器组）" % (ip, name))
            subprocess.call([
                sys.executable,
                os.path.join(HERE, "resolver_viewer.py"),
                os.path.join(ROOT, binrel), ip,
                os.path.join(ROOT, benrel),
                os.path.join(ROOT, malrel),
            ])
            return True
    print("[!] 没找到 %s 的探测数据（它不在这两轮的 1000 台解析器里）" % ip)
    for name, _, _, _, lstrel in ROUNDS:
        print("    可查的 IP 名单（%s）: %s" % (name, os.path.join(ROOT, lstrel)))
    return False


def main():
    if len(sys.argv) > 1:
        query(sys.argv[1])
        return
    print("==== 缓存潜望镜 · 解析器查询 ====")
    print("输入 IP 回车即可查看它的 10 天探测结果；输入 q 退出")
    print("现成示例: 121.101.135.1 (第二轮·命中率94%)  100.42.196.37 (第一轮)  157.120.239.242 (第一轮)")
    while True:
        try:
            ip = input("\nIP> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not ip:
            continue
        if ip.lower() in ("q", "quit", "exit"):
            break
        query(ip)


if __name__ == "__main__":
    main()
