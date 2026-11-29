#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段④(修正版)缓存探测引擎 —— 对应论文第5章 Cache Periscope 模块③

核心机制(论文5.4.3):
  - RD=0 非递归查询: 命中=答案段含A记录(纯缓存应答, 不触发上游查询, 权威零负载)
  - 每解析器一条 1次/秒 的查询流, 按 TTL 组调度: 组g 的域名在轮次内逐个探测,
    一轮结束后下一轮定在 (本轮开始 + 组TTL) → 每域名重探间隔 = 组TTL,
    不会自加热缓存; 多组需求合计超过 1q/s 时(组2)自动排队拉伸, 速率仍 <=1q/s
  - 统计按(解析器,域名,天)聚合: 每解析器一个二进制文件(12天 x (4+6N)字节),
    probes/hits/tmo 三个 uint16 计数; 命中明细仅 --hits-detail 时落盘
  - state.json 断点续跑; 每天 0 点自动翻日; 每 5 分钟落盘一次

用法: python3 phase4b_probe.py resolvers.csv domains1.csv [domains2.csv ...] OUTDIR [--limit N] [--hits-detail]
输出: OUTDIR/res_<ip>.bin  OUTDIR/state.json  OUTDIR/hits_detail.csv(可选)
"""
import asyncio
import json
import os
import signal
import struct
import sys
import time
from array import array

import dns.asyncquery
import dns.message
import dns.rdatatype

INTERVAL = 1.0       # 每解析器 1 次/秒
TIMEOUT = 3.0        # 单查询超时
FLUSH_SEC = 300      # 落盘周期
NDAYS = 12           # 预留天数槽位(10天实验+余量)
RD_MASK = ~0x0100    # 清 dns.flags.RD 位
MAGIC = b"CP4B"
HDR = struct.Struct("=4sBIII")   # magic, ver, day0, N域名, 天数槽


def load_csv(path):
    rows = []
    for ln in open(path, encoding="utf-8", errors="ignore"):
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            rows.append([x.strip() for x in ln.split(",")])
    return rows


def is_ip(s):
    p = s.split(".")
    return len(p) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in p)


def day_int():
    return int(time.strftime("%Y%m%d"))


def block_size(n):
    return 4 + 6 * n      # day I + probes H*n + hits H*n + tmo H*n


class ResFile:
    """每解析器一个文件: 按天分槽, 槽内 probes/hits/tmo 三个 uint16 数组"""

    def __init__(self, path, n, day0):
        self.n = n
        if os.path.exists(path) and os.path.getsize(path) > 0:
            self.f = open(path, "r+b")
        else:
            self.f = open(path, "w+b")
            self.f.write(HDR.pack(MAGIC, 1, day0, n, NDAYS))
            self.f.truncate(HDR.size + NDAYS * block_size(n))
        self.f.seek(0)
        mag, ver, d0, dn, nd = HDR.unpack(self.f.read(HDR.size))
        assert mag == MAGIC and dn == n, "文件与域名列表不匹配: " + path
        self.day0, self.ndays = d0, nd

    def _slot(self, day):
        # YYYYMMDD 整数差在跨月时不是天数差(20261101-20261031=70), 必须按真实日期算
        from datetime import date
        d = lambda x: date(x // 10000, x // 100 % 100, x % 100)
        k = (d(day) - d(self.day0)).days
        if k >= self.ndays:          # 超期运行: 扩容
            self.ndays += 6
            self.f.truncate(HDR.size + self.ndays * block_size(self.n))
            self.f.seek(0)
            self.f.write(HDR.pack(MAGIC, 1, self.day0, self.n, self.ndays))
        return k

    def write_block(self, day, probes, hits, tmo):
        k = self._slot(day)
        self.f.seek(HDR.size + k * block_size(self.n))
        self.f.write(struct.pack("=I", day))
        self.f.write(probes.tobytes())
        self.f.write(hits.tobytes())
        self.f.write(tmo.tobytes())
        self.f.flush()

    def read_block(self, day):
        """返回 (probes, hits, tmo) 或 None(当天还没数据)"""
        from datetime import date
        d = lambda x: date(x // 10000, x // 100 % 100, x % 100)
        k = (d(day) - d(self.day0)).days
        if not 0 <= k < self.ndays:
            return None
        self.f.seek(HDR.size + k * block_size(self.n))
        b = self.f.read(block_size(self.n))
        if len(b) < block_size(self.n) or b[:4] == b"\0" * 4:
            return None
        d, = struct.unpack("=I", b[:4])
        if d != day:
            return None
        off = 4
        probes = array("H")
        probes.frombytes(b[off:off + 2 * self.n])
        off += 2 * self.n
        hits = array("H")
        hits.frombytes(b[off:off + 2 * self.n])
        off += 2 * self.n
        tmo = array("H")
        tmo.frombytes(b[off:off + 2 * self.n])
        return probes, hits, tmo

    def close(self):
        self.f.close()


async def probe_rd0(ip, domain):
    """非递归查询。返回 2=命中A记录, 1=有响应无A(未命中), 0=无响应"""
    q = dns.message.make_query(domain, "A", use_edns=False)
    q.flags &= RD_MASK
    try:
        r = await asyncio.wait_for(
            dns.asyncquery.udp(q, ip, timeout=2.0), TIMEOUT)
    except Exception:
        return 0, None
    for rrset in (r.answer or []):
        if rrset.rdtype == dns.rdatatype.A:
            return 2, int(rrset.ttl)
    return 1, None


async def resolver_loop(ip, doms, by_group, rf, hitf, state, stats, stop):
    n = len(doms)
    day = day_int()
    saved = state.get(ip) or {}
    i = {g: int(saved.get("i", {}).get(str(g), 0)) for g in by_group}
    now_t = time.time()
    rs = {g: float(saved.get("rs", {}).get(str(g), now_t)) for g in by_group}
    nr = {g: float(saved.get("nr", {}).get(str(g), now_t - 1)) for g in by_group}
    blk = rf.read_block(day)
    if blk:
        probes, hits, tmo = blk
    else:
        probes = array("H", [0]) * n
        hits = array("H", [0]) * n
        tmo = array("H", [0]) * n
    groups = sorted(by_group)
    next_send = time.monotonic()
    last_flush = time.time()
    q = h = 0           # 本进程累计(不随翻日清零)
    while not stop.is_set():
        g = min(groups, key=lambda x: nr[x])
        wait = max(next_send - time.monotonic(), nr[g] - time.time())
        if wait > 0:
            try:
                await asyncio.wait_for(stop.wait(), timeout=wait)
            except asyncio.TimeoutError:
                pass
        d2 = day_int()
        if d2 != day:                              # 翻日
            rf.write_block(day, probes, hits, tmo)
            day = d2
            probes = array("H", [0]) * n
            hits = array("H", [0]) * n
            tmo = array("H", [0]) * n
        lst = by_group[g]
        j = i[g]
        if j == 0:
            rs[g] = time.time()                    # 本轮开始
        flat = lst[j]
        dom_id, domain, grp = doms[flat]
        code, ttl = await probe_rd0(ip, domain)
        probes[flat] += 1
        q += 1
        if code == 2:
            hits[flat] += 1
            h += 1
            if hitf:
                hitf.write("%s,%s,%s,%s,%s\n" % (
                    day, time.strftime("%H:%M:%S"), ip, dom_id, ttl or 0))
        elif code == 0:
            tmo[flat] += 1
        j += 1
        if j >= len(lst):
            j = 0
            nr[g] = rs[g] + g                      # 下一轮 = 本轮开始 + 组TTL
        i[g] = j
        next_send = max(time.monotonic() + INTERVAL, next_send + INTERVAL)
        if time.time() - last_flush >= FLUSH_SEC:
            rf.write_block(day, probes, hits, tmo)
            state[ip] = {"i": {str(k): v for k, v in i.items()},
                         "rs": {str(k): v for k, v in rs.items()},
                         "nr": {str(k): v for k, v in nr.items()}}
            stats[ip] = (q, h)
            last_flush = time.time()
    rf.write_block(day, probes, hits, tmo)
    state[ip] = {"i": {str(k): v for k, v in i.items()},
                 "rs": {str(k): v for k, v in rs.items()},
                 "nr": {str(k): v for k, v in nr.items()}}
    stats[ip] = (q, h)
    rf.close()


async def main():
    args = sys.argv[1:]
    hits_detail = "--hits-detail" in args
    args = [a for a in args if a != "--hits-detail"]
    limit = None
    if "--limit" in args:
        i = args.index("--limit")
        limit = int(args[i + 1])
        del args[i:i + 2]
    resolvers_csv, domain_csvs, outdir = args[0], args[1:-1], args[-1]
    os.makedirs(outdir, exist_ok=True)

    resolvers = [r[0] for r in load_csv(resolvers_csv) if r and is_ip(r[0])]
    doms = []
    for dc in domain_csvs:
        doms += [(int(d[0]), d[1], int(d[2])) for d in load_csv(dc) if len(d) >= 3]
    by_group = {}
    for flat, (_, _, g) in enumerate(doms):
        by_group.setdefault(g, []).append(flat)
    if limit:
        resolvers = resolvers[:limit]
    n, nr_ = len(doms), len(resolvers)
    assert n > 0 and nr_ > 0, "域名或解析器列表为空"
    rate = sum(len(by_group[g]) / g for g in by_group)
    print("解析器 %d | 域名 %d | TTL组 %s" % (nr_, n, sorted(by_group)), flush=True)
    print("理论轮询速率 %.2f q/s %s" % (
        rate, "(<=1, 按组TTL间隔轮询)" if rate <= 1
        else "(>1, 自动排队拉伸, 实际速率=1 q/s)"), flush=True)
    print("每域名每天约 %.1f 次探测" % (86400.0 / max(n, 1)), flush=True)

    sfile = os.path.join(outdir, "state.json")
    state = json.load(open(sfile)) if os.path.exists(sfile) else {}
    stats = {ip: (0, 0) for ip in resolvers}
    hitf = open(os.path.join(outdir, "hits_detail.csv"), "a",
                encoding="utf-8", buffering=1) if hits_detail else None
    day0 = day_int()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    rfs = {ip: ResFile(os.path.join(outdir, "res_%s.bin" % ip), n, day0)
           for ip in resolvers}
    tasks = [asyncio.create_task(resolver_loop(ip, doms, by_group, rfs[ip],
                                               hitf, state, stats, stop))
             for ip in resolvers]
    print("已启动 (Ctrl+C/SIGTERM 停止, 每5分钟落盘)", flush=True)
    try:
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=3600)
                break                      # 停止信号: 立即退出
            except asyncio.TimeoutError:
                pass
            tot_q = sum(v[0] for v in stats.values())
            tot_h = sum(v[1] for v in stats.values())
            print("整点: 累计已发 %d 查询, 命中 %d (%.2f%%)" % (
                tot_q, tot_h, 100.0 * tot_h / tot_q if tot_q else 0), flush=True)
    finally:
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        if hitf:
            hitf.close()
        json.dump(state, open(sfile, "w"))
        print("已停止并落盘", flush=True)


if __name__ == "__main__":
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_NOFILE,
                           (65536, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    except Exception:
        pass
    asyncio.run(main())
