#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAPE exe 启动入口: 起服务 -> 等就绪 -> 自动打开浏览器"""
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from app import app


def main():
    t = threading.Thread(
        target=lambda: uvicorn.run(app, host="127.0.0.1", port=8000,
                                   log_level="warning"),
        daemon=True)
    t.start()

    # 等服务就绪(最多 30 秒)
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:8000/api/health",
                                   timeout=1)
            break
        except Exception:
            time.sleep(0.5)

    webbrowser.open("http://127.0.0.1:8000/")
    print("CAPE running at http://127.0.0.1:8000/")
    print("Close this window to stop the server.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
