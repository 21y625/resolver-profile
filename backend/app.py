#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAPE 后端: FastAPI 包装画像管线

当前状态: 假数据模式(对任何 IP 返回 sample.json 内容)
接真管线步骤: 把 portrait() 函数体换成真实调用(见 TODO)

运行: pip install fastapi uvicorn && uvicorn app:app --reload
文档: 见 ../docs/api.md(接口契约唯一依据)
"""
import json
import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

HERE = os.path.dirname(os.path.abspath(__file__))

app = FastAPI(title="CAPE API", version="0.1.0")

# 允许前端本地调试跨域访问(浏览器直接打开 index.html 时必需)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# 假数据: 联调前对任何 IP 都返回这份
with open(os.path.join(HERE, "sample.json"), encoding="utf-8") as f:
    FAKE = json.load(f)


@app.get("/api/portrait")
def portrait(ip: str = ""):
    """画像接口: GET /api/portrait?ip=<解析器IP>"""
    if not ip:
        raise HTTPException(status_code=422, detail={"error": "invalid ip"})

    # TODO 接真管线(替换下面三行):
    #   1. 检查 03_数据 对应轮次目录有没有 res_<ip>.bin, 没有 -> 404
    #   2. 复用 01_代码/05_分析查看/portrait.py 的 read_bin/load_domains/
    #      classify_func, 算出 metrics/composition/top_domains
    #   3. 按 docs/api.md 的字段约定组装 JSON 返回
    result = dict(FAKE)
    result["ip"] = ip
    return result


@app.get("/")
def index():
    return {"service": "CAPE API", "docs": "/docs", "contract": "docs/api.md"}
