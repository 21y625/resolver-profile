#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""过滤器①: IP编码域名法 —— 排除转发器(forwarder)

原理(论文 CachePeriscope Filter 1):
给候选解析器发一个查询, 域名的子域编码了它自己的 IP
(如 1.2.3.4 -> 01020304), 随机 nonce 前缀保证名字唯一(绕缓存)。
之后检查我们权威服务器的 query.log:
  - 到达权威的查询源 IP == 域名中编码的 IP → 该解析器自己直接向权威发查询
    → 真递归解析器, 保留
  - 源 IP != 编码 IP → 它把查询转发给了上游(forwarder) → 排除
  - 两轮查询后仍未到达权威 → 不能证明它自己发查询 → 保守排除

前置条件: BIND 已开启 query log 到 /var/log/named/query.log
(见 deploy/bind/named.conf.local 的 logging 块)

用法: python3 filter1_ipencoded.py <输入IP列表> <输出前缀>
输出: <前缀>_pass.csv / <前缀>_fail.csv(含实际源IP) / <前缀>_unseen.csv
"""
import random
import re
import subprocess
import sys
import time

QUERYLOG = "/var/log/named/query.log"
ZDNS = "/opt/scandata/zdns"
ZONE = "ip.example-cp.me"
THREADS = 1000   # zdns 并发线程 (~温和限速, 每 IP 仅 1 个查询)


def ip2hex(ip):
    """1.2.3.4 -> 01020304"""
    return "".join("%02x" % int(o) for o in ip.split("."))


def load_ips(path):
    ips = []
    for ln in open(path, encoding="utf-8", errors="ignore"):
        s = ln.strip()
        if s:
            ips.append(s)
    return ips


def send_queries(ips, nonce, out_pfx, round_no):
    """用 zdns 批量发送编码查询, 等日志落盘后返回"""
    inp = "/opt/scandata/filter1_input_r%d.txt" % round_no
    with open(inp, "w") as f:
        for ip in ips:
            f.write("%s.%s.%s,%s\n" % (nonce, ip2hex(ip), ZONE, ip))
    out = "/opt/scandata/%s_zdns_r%d.json" % (out_pfx, round_no)
    with open(out, "w") as fo:
        r = subprocess.run(
            [ZDNS, "A", "--input-file", inp, "--threads", str(THREADS),
             "--network-timeout", "3", "--retries", "1"],
            stdout=fo, stderr=subprocess.DEVNULL)
    print("[第%d轮] zdns 发送 %d 个查询 (返回码 %d)" % (round_no, len(ips), r.returncode))
    time.sleep(8)  # 等 query.log 落盘


RE_CLIENT = re.compile(
    r"client @0x[0-9a-f]+ (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})#\d+ \(([^)]+)\)")


def parse_querylog(nonce):
    """从 query.log 提取 {完整域名: 源IP集合}"""
    src = {}
    for ln in open(QUERYLOG, encoding="utf-8", errors="ignore"):
        m = RE_CLIENT.search(ln)
        if not m:
            continue
        src_ip = m.group(1)
        name = m.group(2).lower().rstrip(".")
        if name.startswith(nonce + ".") and name.endswith("." + ZONE):
            src.setdefault(name, set()).add(src_ip)
    return src


def compare(ips, nonce, src):
    passed, failed, unseen = [], [], []
    for ip in ips:
        key = "%s.%s.%s" % (nonce, ip2hex(ip), ZONE)
        seen = src.get(key, set())
        if ip in seen:
            passed.append(ip)
        elif seen:
            failed.append((ip, sorted(seen)[0]))
        else:
            unseen.append(ip)
    return passed, failed, unseen


def main():
    if len(sys.argv) != 3:
        sys.exit("用法: filter1_ipencoded.py <输入IP列表> <输出前缀>")
    in_path, out_pfx = sys.argv[1], sys.argv[2]
    ips = load_ips(in_path)
    print("候选解析器: %d" % len(ips))

    # 第1轮
    nonce1 = "".join(random.choices("0123456789abcdef", k=8))
    send_queries(ips, nonce1, out_pfx, 1)
    passed, failed, unseen = compare(ips, nonce1, parse_querylog(nonce1))
    print("[第1轮] 通过 %d | 转发器 %d | 未见 %d" % (len(passed), len(failed), len(unseen)))

    # 第2轮: 只重试"未见"的(可能是丢包), 换新 nonce
    if unseen:
        nonce2 = "".join(random.choices("0123456789abcdef", k=8))
        send_queries(unseen, nonce2, out_pfx, 2)
        p2, f2, unseen_final = compare(unseen, nonce2, parse_querylog(nonce2))
        passed += p2
        failed += f2
        unseen = unseen_final
        print("[第2轮重试] 补通过 %d | 转发器 %d | 仍未见 %d" % (len(p2), len(f2), len(unseen_final)))

    with open("%s_pass.csv" % out_pfx, "w") as f:
        f.write("\n".join(sorted(passed)) + "\n")
    with open("%s_fail.csv" % out_pfx, "w") as f:
        f.write("\n".join("%s,%s" % (ip, src) for ip, src in sorted(failed)) + "\n")
    with open("%s_unseen.csv" % out_pfx, "w") as f:
        f.write("\n".join(sorted(unseen)) + "\n")
    print("结果: PASS %d | FAIL(转发器) %d | UNSEEN %d" % (len(passed), len(failed), len(unseen)))
    print("输出: %s_pass.csv / %s_fail.csv / %s_unseen.csv" % (out_pfx, out_pfx, out_pfx))


if __name__ == "__main__":
    main()
