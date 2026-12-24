#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAPE 探测引擎: 对目标解析器发起 RD=0 缓存探测(快速探针模式)

用法(独立测试): python probe_engine.py <解析器IP> <域名数> <轮数>
核心: probe_domain() 单次探测; ProbeTask 后台任务(环轮询, 限速 1 q/s)
结果落盘 JSON: probe_results/<ip>.json  {域名: [probes, hits, tmo]}
"""
import json
import os
import sys
import threading
import time
import uuid

import dns.exception
import dns.flags
import dns.message
import dns.query

HERE = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, "frozen", False):
    # 打包为 exe 运行时: 结果存到 exe 同目录的 probe_results(持久化, 重启后仍在)
    RESULT_DIR = os.path.join(os.path.dirname(sys.executable), "probe_results")
else:
    RESULT_DIR = os.path.join(HERE, "probe_results")
os.makedirs(RESULT_DIR, exist_ok=True)

QPS = 1.0          # 限速: 每秒最多 1 次查询(伦理约束)
TIMEOUT = 2.0      # 单次查询超时(秒)

# 候选域名池: 从第二轮探测列表加载(良性域名, 按 id 顺序即排名近似顺序)
_LIST_CACHE = None


def load_domain_pool(max_n=None):
    """加载候选域名池(高排名在前)"""
    global _LIST_CACHE
    if _LIST_CACHE is None:
        csv_path = os.path.join(HERE, "data", "domains_g2_benign.csv")
        doms = []
        with open(csv_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split(",")
                if len(parts) >= 2 and parts[0].isdigit():
                    doms.append((int(parts[0]), parts[1]))
        doms.sort()
        _LIST_CACHE = [d for _, d in doms]
    if max_n:
        return _LIST_CACHE[:max_n]
    return _LIST_CACHE


def probe_domain(resolver_ip, domain, timeout=TIMEOUT):
    """向解析器发 RD=0 非递归查询, 返回 'hit' / 'miss' / 'timeout'

    hit     = 响应含答案(answer section 非空), 说明该域名在解析器缓存中
    miss    = 响应无答案(返回引用), 缓存中无该域名
    timeout = 无响应
    """
    q = dns.message.make_query(domain, "A")
    q.flags &= ~dns.flags.RD       # 清 RD 位: 非递归查询(只问缓存)
    try:
        resp = dns.query.udp(q, resolver_ip, timeout=timeout)
        return "hit" if len(resp.answer) > 0 else "miss"
    except dns.exception.Timeout:
        return "timeout"
    except Exception:
        return "timeout"


class ProbeTask(threading.Thread):
    """后台探测任务: 对域名池环轮询 rounds 轮, 限速 1 q/s"""

    def __init__(self, ip, domains, rounds=1):
        super().__init__(daemon=True)
        self.task_id = uuid.uuid4().hex[:8]
        self.ip = ip
        self.domains = domains
        self.rounds = rounds
        self.status = "pending"          # pending/running/done/error
        self.error = None
        self.progress = {"done": 0, "total": len(domains) * rounds,
                         "hits": 0, "misses": 0, "timeouts": 0,
                         "current_round": 0}
        self.results = {d: [0, 0, 0] for d in domains}   # 域名 -> [探测, 命中, 超时]
        self._stop = threading.Event()

    def run(self):
        self.status = "running"
        try:
            for r in range(self.rounds):
                if self._stop.is_set():
                    break
                self.progress["current_round"] = r + 1
                for d in self.domains:
                    if self._stop.is_set():
                        break
                    verdict = probe_domain(self.ip, d)
                    self.results[d][0] += 1
                    if verdict == "hit":
                        self.results[d][1] += 1
                        self.progress["hits"] += 1
                    elif verdict == "timeout":
                        self.results[d][2] += 1
                        self.progress["timeouts"] += 1
                    else:
                        self.progress["misses"] += 1
                    self.progress["done"] += 1
                    time.sleep(1.0 / QPS)     # 限速
            if not self._stop.is_set():
                self.status = "done"
                self._save()
        except Exception as e:
            self.status = "error"
            self.error = str(e)

    def stop(self):
        self._stop.set()
        self.status = "done"
        self._save()

    def _save(self):
        path = os.path.join(RESULT_DIR, self.ip + ".json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"ip": self.ip, "domains": self.domains,
                       "results": self.results,
                       "finished": self.progress["done"]},
                      f, ensure_ascii=False)

    def snapshot(self):
        """任务状态快照(给 API)"""
        p = self.progress
        total = p["total"] or 1
        return {
            "task_id": self.task_id,
            "ip": self.ip,
            "status": self.status,
            "error": self.error,
            "progress": round(100.0 * p["done"] / total, 1),
            "done": p["done"], "total": total,
            "hits": p["hits"], "misses": p["misses"],
            "timeouts": p["timeouts"],
            "current_round": p["current_round"],
            "rounds": self.rounds,
            "hit_rate": round(100.0 * p["hits"] / p["done"], 2) if p["done"] else 0,
        }


TASKS = {}   # task_id -> ProbeTask


# 知名公共 DNS 供应商(42 家名单的子集): 预检直接判定不可用
PUBLIC_DNS = {
    "8.8.8.8": "Google Public DNS", "8.8.4.4": "Google Public DNS",
    "1.1.1.1": "Cloudflare DNS", "1.0.0.1": "Cloudflare DNS",
    "9.9.9.9": "Quad9", "208.67.222.222": "OpenDNS",
    "114.114.114.114": "114DNS", "114.114.115.115": "114DNS",
    "223.5.5.5": "阿里公共DNS", "223.6.6.6": "阿里公共DNS",
    "119.29.29.29": "DNSPod", "180.76.76.76": "百度公共DNS",
}


def _fresh_ttl(domain="github.com"):
    """向系统默认 DNS 发递归查询, 取该域名的原始(新鲜) TTL"""
    q = dns.message.make_query(domain, "A")
    try:
        resp = dns.query.udp(q, "8.8.8.8", timeout=TIMEOUT)
        if resp.answer:
            return resp.answer[0].ttl
    except Exception:
        pass
    return None


def precheck(resolver_ip):
    """目标预检(filter2 简化版): 判断该 IP 是否适合缓存探测

    判据: 缓存命中的应答 TTL 会被消耗(明显小于新鲜 TTL),
          转发器会向上游递归拿新鲜解析(TTL 接近新鲜值)
    返回 {"ok": bool, "verdict": str, "detail": str}
    """
    if resolver_ip in PUBLIC_DNS:
        return {"ok": False, "verdict": "公共 DNS",
                "detail": PUBLIC_DNS[resolver_ip] + ": 公共大厂解析器, 缓存为全球用户共享, 无法归因到特定网络"}

    # 检查① 开放 DNS 服务: RD=0 查询, 无响应即不可探测
    q = dns.message.make_query("github.com", "A")
    q.flags &= ~dns.flags.RD
    try:
        resp = dns.query.udp(q, resolver_ip, timeout=TIMEOUT)
    except dns.exception.Timeout:
        return {"ok": False, "verdict": "不可探测",
                "detail": "目标未响应 DNS 查询: 53 端口未开放或非解析器"}
    except Exception as e:
        return {"ok": False, "verdict": "不可探测", "detail": "查询异常: %s" % e}

    # 无答案: 返回引用 = 真递归且无缓存 -> 合格
    if not resp.answer:
        return {"ok": True, "verdict": "合格",
                "detail": "RD=0 查询返回引用(缓存中无此域名), 目标为开放递归解析器, 可进行探测"}

    # 有答案: 用 TTL 消耗判断缓存命中 vs 转发器新鲜解析
    ttl = resp.answer[0].ttl
    fresh = _fresh_ttl()
    if fresh is None:
        return {"ok": True, "verdict": "合格",
                "detail": "目标响应了缓存答案(无法获取新鲜 TTL 对比, 默认合格)"}
    if ttl <= fresh * 0.9:
        return {"ok": True, "verdict": "合格",
                "detail": "应答 TTL %d 秒(新鲜值 %d 秒, 已消耗): 目标缓存可观测, 适合探测"
                        % (ttl, fresh)}
    return {"ok": False, "verdict": "疑似转发器",
            "detail": "应答 TTL %d 秒接近新鲜值 %d 秒: 目标疑似将查询转发上游做新解析, 缓存命中无法归因到其自身用户"
                    % (ttl, fresh)}


def start_probe(ip, pool_size=500, rounds=1):
    """启动探测任务, 返回 task_id"""
    domains = load_domain_pool(pool_size)
    task = ProbeTask(ip, domains, rounds)
    TASKS[task.task_id] = task
    task.start()
    return task.task_id


def get_task(task_id):
    return TASKS.get(task_id)


if __name__ == "__main__":
    # 独立命令行测试: python probe_engine.py <IP> <域名数> <轮数>
    ip = sys.argv[1] if len(sys.argv) > 1 else "121.101.135.1"
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    print("探测 %s | %d 域名 x %d 轮 | 限速 1 q/s" % (ip, n, rounds))
    tid = start_probe(ip, n, rounds)
    task = get_task(tid)
    while task.is_alive():
        s = task.snapshot()
        print("\r进度 %.1f%% | 命中 %d | 超时 %d" % (
            s["progress"], s["hits"], s["timeouts"]), end="")
        time.sleep(5)
    s = task.snapshot()
    print("\n完成: 状态 %s | 命中率 %.1f%%" % (s["status"], s["hit_rate"]))
    print("结果文件:", os.path.join(RESULT_DIR, ip + ".json"))
