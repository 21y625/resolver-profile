#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAPE exe 启动入口: 起服务 -> 等就绪 -> 自动打开浏览器"""
import os
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from app import app

# 环境变量: CAPE_HOST=0.0.0.0 可让其它机器访问(作为远程探测服务器);
#           CAPE_PORT 默认 8000
HOST = os.environ.get("CAPE_HOST", "127.0.0.1")
PORT = int(os.environ.get("CAPE_PORT", "8000"))
LOOPBACK = HOST in ("127.0.0.1", "localhost")
PROBE_HOST = "127.0.0.1" if HOST in ("0.0.0.0", "::") else HOST


def main():
    t = threading.Thread(
        target=lambda: uvicorn.run(app, host=HOST, port=PORT,
                                   log_level="warning"),
        daemon=True)
    t.start()

    # 等服务就绪(最多 60 秒)
    for _ in range(120):
        try:
            urllib.request.urlopen("http://%s:%d/api/health" % (PROBE_HOST, PORT),
                                   timeout=1)
            break
        except Exception:
            time.sleep(0.5)

    if LOOPBACK:
        webbrowser.open("http://127.0.0.1:%d/" % PORT)
    print("CAPE running at http://%s:%d/" % (HOST, PORT))
    print("Close this window to stop the server.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
