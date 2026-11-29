#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""过滤器③: 9档TTL阶梯缓存行为测试 + 大型公共DNS供应商ASN排除

原理(论文 CachePeriscope Filter 3):
权威侧配置 9 条不同 TTL 的记录 (300~14400s, 见 zone 文件 ttl300~ttl14400)。
对每个候选解析器:
  第1轮: 带随机 nonce 前缀查询 9 条记录(名字唯一=不可能有既有缓存),
         记返回 TTL → 应 ≈ 权威设定值
  等 INTERVAL 秒(默认 60)
  第2轮: 用相同域名再查 → 应命中缓存, TTL ≈ 第1轮值 - 实际间隔
异常 → 排除:
  - 第1轮 TTL 高于设定值+10s: 缓存投毒/篡改 TTL 痕迹
  - 第1轮 TTL 偏离设定值(±10s): 共享缓存/预取等异常
  - 第2轮 TTL 未按间隔递减(±15s): 不缓存或每次回源
之后用 GeoLite2-ASN 排除大型公共 DNS 供应商(anycast 集群不适合单点缓存探测)。

用法: python3 filter3_ttl.py <输入IP列表> <输出前缀> [间隔秒, 默认60]
输出: <前缀>_pass.csv / <前缀>_fail.csv(ip,原因) / <前缀>_noresp.csv
"""
import asyncio
import random
import re
import subprocess
import sys
import time

import dns.asyncquery
import dns.message

TTLS = [300, 600, 900, 1800, 3600, 5400, 7200, 10800, 14400]
ZONE = "example-cp.me"
OUR = "43.134.56.104"
BATCH = 2000   # 每批并发上限(全局温和限速)
MAXSOCK = 800  # 全局 in-flight 上限(每次查询一个 socket, 防撞文件描述符上限)
sem = asyncio.Semaphore(MAXSOCK)

# 大型公共 DNS 供应商排除名单(anycast/集群, 排除)。
# 论文排除了"138 个大型 DNS 供应商 IP", 引自 NDSS'24 (Liu et al., protective
# DNS) 的 42 家供应商清单(28 PDNS + 14 非 PDNS, 运行于 155 个 IP)。
# 论文未公开 138 个 IP 的具体名单, 精确还原不可能; 本名单按"供应商维度"对齐:
#   - LARGE_ASNS: 有自有 ASN 的供应商(anycast 按 ASN 排除, 一家可能多个 ASN)
#   - LARGE_IPS:  租用托管机房、无自有 ASN 的供应商(按具体服务 IP 排除;
#                 不能按机房 ASN 排除, 否则误伤机房内正常解析器, 例如 360/OneDNS
#                 的 IP 在电信/联通段, 按 ASN 会把整个运营商的解析器删光)
# Strongarm(2018 被 PAN 收购停运)与 DNSCrypt(captnemo 教程站, 非服务商)
# 无法确认服务 IP, 未列入。
LARGE_ASNS = {
    15169,                        # Google Public DNS
    13335,                        # Cloudflare
    36692, 36691,                 # OpenDNS (Cisco)
    19281, 42,                    # Quad9 / WoodyNet
    13238,                        # Yandex DNS
    37963, 45102,                 # 阿里云 AliDNS
    45090, 63594, 132203,         # 腾讯 DNSPod / 腾讯云
    38365,                        # 百度 DNS
    3356,                         # Level3 (4.2.2.x)
    19905, 12008,                 # Neustar UltraDNS / Vercara
    208537, 205157,               # CleanBrowsing
    212772,                       # AdGuard DNS
    25192, 20701,                 # CZ.NIC (Odvr 用 AS20701, 注册局 anycast 25192)
    26415,                        # Verisign Public DNS
    559,                          # SWITCH Public DNS
    33517,                        # Oracle Dyn Public DNS (216.146.x 已迁 31898,
                                  #   但 31898 是 Oracle Cloud 主 AS, 按 ASN 会误伤
                                  #   OCI 云服务器, 故 Dyn 按 IP 排除, 见 LARGE_IPS)
    55195, 40568,                 # CIRA Canadian Shield (服务 IP 在 40568)
    26658, 23393,                 # Comodo Secure DNS / NuCDN
    34939,                        # NextDNS
    51289,                        # SkyDNS (RU)
    57926,                        # SafeDNS
    61005,                        # Freenom World DNS / OpenTLD
    20766,                        # FDN (French Data Network)
    398962,                       # ControlD
    204136,                       # OpenNIC (官方入口)
}

LARGE_IPS = {
    "216.146.35.35", "216.146.36.35",       # Oracle Dyn Public DNS (在 AS31898 云段内)
    "205.171.3.65", "205.171.2.65",         # CenturyLink DNS (AS209 含家宽段, 不能按 ASN)
    "114.114.114.114", "114.114.115.115",   # 114DNS (租 Zenlayer 段)
    "101.226.4.6", "218.30.118.6",          # 360 安全 DNS (电信段)
    "117.50.10.10", "52.80.66.66",          # OneDNS 微步在线 (联通/光环新网段)
    "94.130.180.225", "78.47.64.161",       # DNS for Family (Hetzner)
    "176.9.93.198", "176.9.1.117",          # DNS Forge (Hetzner)
    "95.216.24.230",                        # Snopyta DNS (Hetzner)
    "38.132.106.139",                       # CyberGhost DNS (M247)
    "45.77.165.194",                        # Fourth Estate DNS (Vultr)
    "198.54.117.10",                        # SafeServe DNS (Namecheap)
    "37.235.1.174", "37.235.1.177",         # Free DNS freedns.zone (Anexia)
    "84.200.69.80", "84.200.70.40",         # DNS.WATCH (firstcolo)
    "76.76.19.19", "76.223.122.150",        # Alternate DNS (GCP/AWS)
    "104.197.28.121",                       # SafeSurfer DNS (GCP)
    "92.38.152.163", "92.38.154.163",       # Comss DNS (EdgeCenter/G-Core)
    "5.2.75.75", "45.79.120.233",           # Aha DNS (NL/IN)
    "45.67.219.208", "185.213.26.187",      # Aha DNS (US)
    "174.138.21.128", "188.166.206.224",    # Privacy-First DNS Tiarap (DO/新加坡)
}
MMDB_ASN = "/opt/geolite/GeoLite2-ASN.mmdb"

try:
    import geoip2.database
    _reader = geoip2.database.Reader(MMDB_ASN)

    def get_asn(ip):
        try:
            return _reader.asn(ip).autonomous_system_number
        except Exception:
            return None
except ImportError:
    def get_asn(ip):
        try:
            out = subprocess.run(
                ["mmdblookup", "--file", MMDB_ASN, "--ip", ip,
                 "autonomous_system_number"],
                capture_output=True, text=True, timeout=10)
            m = re.search(r"(\d+)\s*<", out.stdout)
            return int(m.group(1)) if m else None
        except Exception:
            return None


def make_query(nonce, ttl):
    return dns.message.make_query("%s.ttl%d.%s." % (nonce, ttl, ZONE), "A")


async def probe_ttls(ip, nonce):
    """查 9 条记录, 返回 TTL 列表(无响应处为 None) + 完成时刻"""
    qs = [make_query(nonce, t) for t in TTLS]

    async def one(q):
        async with sem:
            try:
                r = await asyncio.wait_for(dns.asyncquery.udp(q, ip, timeout=2), 4)
            except Exception:
                return None
        for rrset in (r.answer or []):
            # dnspython 2.x 迭代 RRset 产出 Rdata(如"43.134.56.104", 无TTL字段),
            # 必须从 RRset 级取 ttl, 不能用 str(rr).split()[1]
            if OUR in rrset.to_text():
                return int(rrset.ttl)
        return None

    out = await asyncio.gather(*(one(q) for q in qs))
    return out, time.time()


async def run_batch(batch, nonce, store):
    t0 = time.time()
    out = await asyncio.gather(*(probe_ttls(ip, nonce) for ip in batch))
    for ip, (ttls, t) in zip(batch, out):
        store[ip] = (ttls, t)
    elapsed = time.time() - t0
    if elapsed < 1:
        await asyncio.sleep(1 - elapsed)  # 温和限速


def judge(ttls1, ttls2, interval):
    """返回 None=通过; 否则返回失败原因"""
    if any(t is None for t in ttls1) or any(t is None for t in ttls2):
        return "无响应"
    for ttl, a, b in zip(TTLS, ttls1, ttls2):
        if a > ttl + 10:
            return "TTL高于设定值: ttl%d 第1轮=%d" % (ttl, a)
        if abs(a - ttl) > 10:
            return "TTL偏离设定值: ttl%d 第1轮=%d" % (ttl, a)
        if abs(b - (a - interval)) > 15:
            return "TTL未按缓存递减: ttl%d %d->%d(间隔%d)" % (ttl, a, b, interval)
    return None


async def main():
    if len(sys.argv) < 3:
        sys.exit("用法: filter3_ttl.py <输入IP列表> <输出前缀> [间隔秒, 默认60]")
    in_path, out_pfx = sys.argv[1], sys.argv[2]
    interval = int(sys.argv[3]) if len(sys.argv) > 3 else 60
    ips = [ln.strip() for ln in open(in_path, encoding="utf-8", errors="ignore")
           if ln.strip()]
    print("候选解析器: %d, 间隔 %ds" % (len(ips), interval))

    nonce = "".join(random.choices("0123456789abcdef", k=8))

    r1, r2 = {}, {}
    print("第1轮: 填充缓存并记录 TTL ...")
    for i in range(0, len(ips), BATCH):
        await run_batch(ips[i:i + BATCH], nonce, r1)
        if (i // BATCH + 1) % 10 == 0:
            print("  第1轮进度 %d/%d" % (min(i + BATCH, len(ips)), len(ips)))

    print("等待 %ds (让缓存 TTL 递减) ..." % interval)
    await asyncio.sleep(interval)

    print("第2轮: 验证 TTL 递减 ...")
    for i in range(0, len(ips), BATCH):
        await run_batch(ips[i:i + BATCH], nonce, r2)
        if (i // BATCH + 1) % 10 == 0:
            print("  第2轮进度 %d/%d" % (min(i + BATCH, len(ips)), len(ips)))

    passed, failed, noresp = [], [], []
    for ip in ips:
        t1, ts1 = r1.get(ip, ([None] * 9, 0))
        t2, ts2 = r2.get(ip, ([None] * 9, 0))
        reason = judge(t1, t2, max(0, int(ts2 - ts1)))
        if reason == "无响应":
            noresp.append(ip)
        elif reason:
            failed.append((ip, reason))
        else:
            passed.append(ip)
    print("[TTL测试] 通过 %d | 行为异常 %d | 无响应 %d" % (
        len(passed), len(failed), len(noresp)))

    # noresp 重试一轮(丢包容错): 新 nonce = 新名字 = 无既有缓存, 逻辑与首轮一致
    if noresp:
        print("重试 %d 个无响应解析器 ..." % len(noresp))
        nonce2 = "".join(random.choices("0123456789abcdef", k=8))
        rr1, rr2 = {}, {}
        for i in range(0, len(noresp), BATCH):
            await run_batch(noresp[i:i + BATCH], nonce2, rr1)
        await asyncio.sleep(interval)
        for i in range(0, len(noresp), BATCH):
            await run_batch(noresp[i:i + BATCH], nonce2, rr2)
        passed2, failed2, noresp2 = [], [], []
        for ip in noresp:
            t1, ts1 = rr1.get(ip, ([None] * 9, 0))
            t2, ts2 = rr2.get(ip, ([None] * 9, 0))
            reason = judge(t1, t2, max(0, int(ts2 - ts1)))
            if reason == "无响应":
                noresp2.append(ip)
            elif reason:
                failed2.append((ip, reason))
            else:
                passed2.append(ip)
        passed += passed2
        failed += failed2
        noresp = noresp2
        print("[重试轮] 补通过 %d | 异常 %d | 仍无响应 %d" % (
            len(passed2), len(failed2), len(noresp2)))

    # 排除大型供应商(仅对 TTL 通过的): 先 ASN, 再具体 IP(托管小供应商)
    asn_excluded = []
    final_pass = []
    for ip in passed:
        if ip in LARGE_IPS:
            asn_excluded.append((ip, "IP名单"))
            continue
        asn = get_asn(ip)
        if asn in LARGE_ASNS:
            asn_excluded.append((ip, asn))
        else:
            final_pass.append(ip)
    print("[ASN排除] 大型供应商 %d | 最终通过 %d" % (
        len(asn_excluded), len(final_pass)))

    with open("%s_pass.csv" % out_pfx, "w") as f:
        f.write("\n".join(sorted(final_pass)) + "\n")
    with open("%s_fail.csv" % out_pfx, "w") as f:
        f.write("\n".join("%s,%s" % (ip, r) for ip, r in sorted(failed)) + "\n")
        for ip, asn in sorted(asn_excluded):
            f.write("%s,大型供应商:%s\n" % (ip, asn))
    with open("%s_noresp.csv" % out_pfx, "w") as f:
        f.write("\n".join(sorted(noresp)) + "\n")
    print("输出: %s_pass.csv / %s_fail.csv / %s_noresp.csv" % (out_pfx, out_pfx, out_pfx))


if __name__ == "__main__":
    asyncio.run(main())
