"""本地/容器启动入口：python -m app。

从环境变量（及 .env）读取 HOST/PORT，关闭 Uvicorn 默认访问日志（由应用输出脱敏日志）。
"""

from __future__ import annotations

import logging

import uvicorn

from .config import Settings


def main() -> None:
    try:
        settings = Settings.from_env()
    except Exception as exc:
        logging.basicConfig(level=logging.ERROR)
        logging.getLogger("risk.main").error("配置错误，服务无法启动：%s", exc)
        raise SystemExit(2)
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        access_log=False,
        proxy_headers=False,
        server_header=False,
        date_header=True,
    )


if __name__ == "__main__":
    main()
