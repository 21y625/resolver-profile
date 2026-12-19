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

# 接入真实画像管线(portrait.py 所在目录)
PIPE_DIR = r"E:\（复现）缓存潜望镜\01_代码\05_分析查看"
sys.path.insert(0, PIPE_DIR)

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

HERE = os.path.dirname(os.path.abspath(__file__))
FRONTEND = os.path.join(HERE, "frontend")

print("[CAPE] 加载分类模型(2.7GB, 约 1-3 分钟)...")
t0 = time.time()
import portrait  # import 时自动加载模型
print("[CAPE] 模型加载完成, 耗时 %.1f 秒" % (time.time() - t0))

import probe_engine

app = FastAPI(title="CAPE API", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

CACHE = {}   # ip -> 契约 JSON


def build_profile(ip):
    """读 bin -> 命中提取 -> 三级分类 -> 按 api.md 契约组装 JSON"""
    for name, binrel, benrel, malrel in portrait.ROUNDS:
        binpath = os.path.join(portrait.ROOT, binrel, "res_" + ip + ".bin")
        if not os.path.exists(binpath):
            continue
        data, day0, ndays = portrait.read_bin(binpath)
        doms = portrait.load_domains(
            os.path.join(portrait.ROOT, benrel),
            os.path.join(portrait.ROOT, malrel))
        agg = portrait.aggregate(data, doms)

        tot_p = agg["tot_p"]
        # 契约口径: hit_domains = 参与画像统计的良性命中域名数(与 sample.json 一致)
        n_hit = sum(n for _, (n, _) in agg["func"])
        metrics = {
            "total_probes": tot_p,
            "total_hits": agg["tot_h"],
            "hit_rate": round(100.0 * agg["tot_h"] / tot_p, 2) if tot_p else 0.0,
            "hit_domains": n_hit,
        }
        composition = [
            {"category": cat, "domains": n, "hits": h,
             "ratio": round(100.0 * n / n_hit, 1) if n_hit else 0.0}
            for cat, (n, h) in agg["func"]          # 已按命中次数排序
        ]
        composition.sort(key=lambda x: -x["domains"])  # 契约: 按域名数降序
        top_domains = [
            {"domain": d, "category": c, "hits": h, "days": dy}
            for h, dy, d, c, _ in agg["rows"][:20]    # 已按命中次数降序
        ]
        return {"ip": ip, "metrics": metrics,
                "composition": composition, "top_domains": top_domains}
    raise HTTPException(status_code=404, detail={"error": "no data for this ip"})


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
    """启动探测任务: {"ip": "...", "pool_size": 500, "rounds": 1}"""
    ip = (body or {}).get("ip", "")
    pool_size = int((body or {}).get("pool_size", 500))
    rounds = int((body or {}).get("rounds", 1))
    if not ip:
        raise HTTPException(status_code=422, detail={"error": "invalid ip"})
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


@app.get("/api/health")
def health():
    return {"service": "CAPE API", "model": "loaded", "cached_ips": len(CACHE)}


# 静态托管前端(必须放在最后注册, 避免覆盖 /api 路由)
app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
