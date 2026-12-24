#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAPE 后端: FastAPI + 真实画像管线 + 前端静态托管

运行: uvicorn app:app --port 8000
  - 启动时加载分类模型(2.7GB, 需 1-3 分钟)
  - GET /api/portrait?ip=xxx   真实画像(读 bin -> 分类 -> 契约 JSON, 带缓存)
  - /                          前端页面(index.html)
契约: 见 ../docs/api.md
"""
import json
import os
import sys
import time

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

HERE = os.path.dirname(os.path.abspath(__file__))
FRONTEND = os.path.join(HERE, "frontend")

print("[CAPE] 加载分类模型...")
t0 = time.time()
import cape_core  # 自包含分类核心(模型在 data/, 0.9MB 小模型)
print("[CAPE] 模型加载完成, 耗时 %.1f 秒" % (time.time() - t0))

import probe_engine

# 启动时: 自动续跑上次未完成的完整探测任务(断点续跑)
probe_engine.resume_full_tasks()

app = FastAPI(title="CAPE API", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

CACHE = {}   # ip -> 契约 JSON


def build_profile(ip):
    """读探测结果 -> 三级分类 -> 按 api.md 契约组装 JSON"""
    # 数据源: 探测任务产出的结果文件
    result_path = os.path.join(probe_engine.RESULT_DIR, ip + ".json")
    if not os.path.exists(result_path):
        raise HTTPException(status_code=404,
                            detail={"error": "no data for this ip: 请先对该 IP 发起探测"})
    with open(result_path, encoding="utf-8") as f:
        raw = json.load(f)
    results = raw.get("results", {})     # 域名 -> [探测, 命中, 超时]

    total_probes = total_hits = hit_domains = 0
    func = {}                            # 类别 -> [域名数, 命中数]
    rows = []                            # (命中数, 命中天数?, 域名, 类别)
    for d, counts in results.items():
        probes, hits, tmo = counts
        if probes <= 0:
            continue
        total_probes += probes
        total_hits += hits
        if hits > 0:
            hit_domains += 1
            cat = cape_core.classify_func(d)
            e = func.setdefault(cat, [0, 0])
            e[0] += 1
            e[1] += hits
            rows.append((hits, d, cat))
    if total_probes == 0:
        raise HTTPException(status_code=404,
                            detail={"error": "no probe data for this ip"})

    metrics = {
        "total_probes": total_probes,
        "total_hits": total_hits,
        "hit_rate": round(100.0 * total_hits / total_probes, 2),
        "hit_domains": hit_domains,
    }
    composition = [
        {"category": cat, "domains": n, "hits": h,
         "ratio": round(100.0 * n / hit_domains, 1) if hit_domains else 0.0}
        for cat, (n, h) in sorted(func.items(), key=lambda x: -x[1][0])
    ]
    rows.sort(key=lambda r: (-r[0], r[1]))
    top_domains = [
        {"domain": d, "category": c, "hits": h, "days": 1}
        for h, d, c in rows[:20]
    ]
    return {"ip": ip, "metrics": metrics,
            "composition": composition, "top_domains": top_domains}


@app.get("/api/portrait")
def api_portrait(ip: str = ""):
    """画像接口: GET /api/portrait?ip=<解析器IP>"""
    if not ip:
        raise HTTPException(status_code=422, detail={"error": "invalid ip"})
    if ip not in CACHE:
        CACHE[ip] = build_profile(ip)
    return CACHE[ip]


@app.post("/api/precheck")
def api_precheck(body: dict):
    """目标预检: {"ip": "..."} -> 是否适合缓存探测"""
    ip = (body or {}).get("ip", "")
    if not ip:
        raise HTTPException(status_code=422, detail={"error": "invalid ip"})
    result = probe_engine.precheck(ip)
    result["ip"] = ip
    return result


@app.post("/api/probe")
def api_start_probe(body: dict):
    """启动探测任务:
       完整模式: {"ip": "...", "days": 10}   (全量 9,565 域名, 按 TTL 组轮询, 持续 days 天)
       快速探针: {"ip": "...", "pool_size": 500, "rounds": 1}
    """
    ip = (body or {}).get("ip", "")
    if not ip:
        raise HTTPException(status_code=422, detail={"error": "invalid ip"})
    if "days" in (body or {}):
        try:
            days = float(body["days"])
        except Exception:
            raise HTTPException(status_code=422, detail={"error": "invalid days"})
        days = max(0.0001, min(days, 30.0))
        tid = probe_engine.start_full_probe(ip, days)
        return {"task_id": tid, "ip": ip, "mode": "full", "days": days,
                "note": "完整探测: 9,565 域名 · 限速 1 q/s · 持续 %g 天" % days}
    pool_size = int((body or {}).get("pool_size", 500))
    rounds = int((body or {}).get("rounds", 1))
    pool_size = max(10, min(pool_size, 9564))   # 域名池上限
    rounds = max(1, min(rounds, 10))
    tid = probe_engine.start_probe(ip, pool_size, rounds)
    return {"task_id": tid, "ip": ip,
            "note": "限速 1 q/s, 预计 %.0f 分钟/轮" % (pool_size / 60)}


@app.get("/api/probe/{task_id}")
def api_probe_status(task_id: str):
    """探测任务进度: 完成后含初步命中统计"""
    task = probe_engine.get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail={"error": "no such task"})
    return task.snapshot()


@app.get("/api/probe")
def api_probe_list():
    return [t.snapshot() for t in probe_engine.TASKS.values()]


@app.get("/api/data")
def api_data_list():
    """列出 probe_results 下已有的探测数据(按 IP 聚合)"""
    rd = probe_engine.RESULT_DIR
    items = {}
    try:
        names = os.listdir(rd)
    except Exception:
        names = []
    for fn in names:
        if fn.endswith("_full_state.json"):
            items.setdefault(fn[:-len("_full_state.json")], {})["state"] = fn
        elif fn.endswith(".json"):
            items.setdefault(fn[:-5], {})["result"] = fn
    out = []
    for ip, fs in items.items():
        size = 0
        mtime = 0
        for fn in fs.values():
            fp = os.path.join(rd, fn)
            try:
                size += os.path.getsize(fp)
                mtime = max(mtime, os.path.getmtime(fp))
            except Exception:
                pass
        info = {"ip": ip, "files": sorted(fs.values()), "size": size,
                "updated": time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)) if mtime else "",
                "mode": "full" if "state" in fs else "quick",
                "finished": 0}
        if "result" in fs:
            try:
                with open(os.path.join(rd, fs["result"]), encoding="utf-8") as f:
                    d = json.load(f)
                info["finished"] = d.get("finished", 0)
                info["mode"] = d.get("mode", info["mode"])
            except Exception:
                pass
        out.append(info)
    out.sort(key=lambda x: x["updated"], reverse=True)
    return out


@app.delete("/api/data")
def api_data_delete(ip: str = ""):
    """删除某个 IP 的全部探测数据(结果+续跑状态), 并停止该 IP 正在运行的任务"""
    if not ip:
        raise HTTPException(status_code=422, detail={"error": "invalid ip"})
    for tid in list(probe_engine.TASKS.keys()):
        t = probe_engine.TASKS.get(tid)
        if getattr(t, "ip", None) == ip:
            try:
                t._stop.set()
            except Exception:
                pass
            probe_engine.TASKS.pop(tid, None)
    deleted = []
    for suffix in (".json", "_full_state.json"):
        fp = os.path.join(probe_engine.RESULT_DIR, ip + suffix)
        if os.path.exists(fp):
            try:
                os.remove(fp)
                deleted.append(os.path.basename(fp))
            except Exception:
                pass
    CACHE.pop(ip, None)
    return {"ok": True, "ip": ip, "deleted": deleted}


@app.get("/api/health")
def health():
    return {"service": "CAPE API", "model": "loaded", "cached_ips": len(CACHE)}


# 静态托管前端(必须放在最后注册, 避免覆盖 /api 路由)
app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
