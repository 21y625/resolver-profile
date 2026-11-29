#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对 f3_pass_final.csv 应用 42 家大型 DNS 供应商名单做减法
名单与 filter3_ttl.py 一致: 38 个自有 ASN + 30 个托管小供应商 IP
(NDSS'24 论文 42 家供应商; 论文的 138 是 IP 数, 名单未公开, 按供应商维度近似)"""
import maxminddb

LARGE_ASNS = {
    15169, 13335, 36692, 36691, 19281, 42, 13238, 37963, 45102,
    45090, 63594, 132203, 38365, 3356, 19905, 12008, 208537, 205157,
    212772, 25192, 20701, 26415, 559, 33517, 55195,
    40568, 26658, 23393, 34939, 51289, 57926, 61005, 20766, 398962, 204136,
}
LARGE_IPS = {
    '114.114.114.114', '114.114.115.115', '101.226.4.6', '218.30.118.6',
    '117.50.10.10', '52.80.66.66', '94.130.180.225', '78.47.64.161',
    '176.9.93.198', '176.9.1.117', '95.216.24.230', '38.132.106.139',
    '45.77.165.194', '198.54.117.10', '37.235.1.174', '37.235.1.177',
    '84.200.69.80', '84.200.70.40', '216.146.35.35', '216.146.36.35',
    '205.171.3.65', '205.171.2.65', '76.76.19.19', '76.223.122.150',
    '104.197.28.121', '92.38.152.163', '92.38.154.163', '5.2.75.75',
    '45.79.120.233', '45.67.219.208', '185.213.26.187', '174.138.21.128',
    '188.166.206.224',
}

r = maxminddb.open_database('/opt/geolite/GeoLite2-ASN.mmdb')
src, dst = '/opt/scandata/f3_pass_final.csv', '/opt/scandata/f3b_pass_final.csv'
kept = excl_asn = excl_ip = 0
by_asn, by_ip = {}, []
with open(src) as f, open(dst, 'w') as o:
    for ln in f:
        ip = ln.strip()
        if not ip:
            continue
        if ip in LARGE_IPS:
            excl_ip += 1
            by_ip.append(ip)
            continue
        asn = (r.get(ip) or {}).get('autonomous_system_number')
        if asn in LARGE_ASNS:
            excl_asn += 1
            by_asn[asn] = by_asn.get(asn, 0) + 1
        else:
            kept += 1
            o.write(ip + '\n')
print('原池 %d | ASN剔除 %d | IP剔除 %d | 保留 %d' % (kept + excl_asn + excl_ip, excl_asn, excl_ip, kept))
for a, n in sorted(by_asn.items(), key=lambda x: -x[1]):
    print('  AS%d: %d' % (a, n))
for ip in sorted(by_ip):
    print('  IP %s' % ip)
