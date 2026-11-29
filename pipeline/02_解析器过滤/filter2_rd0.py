#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""过滤器②: RD=0 非递归测试 —— 排除无视 RD 标志仍做递归的被动应答设备

原理(论文 CachePeriscope Filter 2):
使用从未在任何实验中出现过的域名 rd0test.example-cp-lab.site
(权威已配 A 记录 43.134.56.104, 因此任何解析器缓存中都不可能有它)。
向候选解析器发送 RD=0 (非递归) 查询:
  - 真开放递归解析器: 缓存未命中且 RD=0 → 返回 referral(根NS引用, 无 answer)
    或 REFUSED → 保留
  - 可疑设备(透明代理/被动应答/强制递归): 无视 RD 标志, 自己去递归解析
    并返回 answer → 排除
判据: answer 段含 43.134.56.104 → FAIL; 无 answer → PASS;
      无响应重试一轮, 仍无响应 → 排除(noresp)

用法: python3 filter2_rd0.py <输入IP列表> <输出前缀>
输出: <前缀>_pass.csv / <前缀>_fail.csv / <前缀>_noresp.csv
"""
import asyncio
import sys
import time

import dns.asyncquery
import dns.flags
import dns.message

NAME = "rd0test.example-cp-lab.site."
OUR = "43.134.56.104"
BATCH = 2000   # 每批并发上限(全局温和限速: 每批 >= 1 秒 => <= ~2000 qps)
MAXSOCK = 800  # 全局 in-flight 上限(每次查询一个 socket, 防撞文件描述符上限)
sem = asyncio.Semaphore(MAXSOCK)


def make_query():
    q = dns.message.make_query(NAME, "A")
    q.flags &= ~dns.flags.RD  # RD=0
    return q


async def probe(ip):
    async with sem:
        try:
            r = await asyncio.wait_for(
                dns.asyncquery.udp(make_query(), ip, timeout=2), 4)
        except Exception:
            return None
    for rrset in (r.answer or []):
        for rr in rrset:
            if OUR in str(rr):
                return "FAIL"
    return "PASS"


async def run_batch(batch, results):
    t0 = time.time()
    out = await asyncio.gather(*(probe(ip) for ip in batch))
    for ip, res in zip(batch, out):
        if res is None:
            results["noresp"].append(ip)
        elif res == "FAIL":
            results["fail"].append(ip)
        else:
            results["pass"].append(ip)
    elapsed = time.time() - t0
    if elapsed < 1:
        await asyncio.sleep(1 - elapsed)  # 温和限速


async def main():
    if len(sys.argv) != 3:
        sys.exit("用法: filter2_rd0.py <输入IP列表> <输出前缀>")
    in_path, out_pfx = sys.argv[1], sys.argv[2]
    ips = [ln.strip() for ln in open(in_path, encoding="utf-8", errors="ignore")
           if ln.strip()]
    print("候选解析器: %d" % len(ips))

    results = {"pass": [], "fail": [], "noresp": []}
    for i in range(0, len(ips), BATCH):
        await run_batch(ips[i:i + BATCH], results)
        if (i // BATCH + 1) % 10 == 0:
            print("  进度 %d/%d" % (min(i + BATCH, len(ips)), len(ips)))

    # 无响应的重试一轮
    if results["noresp"]:
        retry = results["noresp"]
        results["noresp"] = []
        for i in range(0, len(retry), BATCH):
            await run_batch(retry[i:i + BATCH], results)
        print("[重试轮] 补通过/补排除完成")

    for kind in ("pass", "fail", "noresp"):
        with open("%s_%s.csv" % (out_pfx, kind), "w") as f:
            f.write("\n".join(sorted(results[kind])) + "\n")
    print("结果: PASS %d | FAIL(强制递归) %d | NORESP %d" % (
        len(results["pass"]), len(results["fail"]), len(results["noresp"])))
    print("输出: %s_pass.csv / %s_fail.csv / %s_noresp.csv" % (out_pfx, out_pfx, out_pfx))


if __name__ == "__main__":
    asyncio.run(main())
