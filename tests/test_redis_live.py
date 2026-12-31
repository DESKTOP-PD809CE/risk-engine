"""真实 Redis 协议路径测试（使用内置极简 RESP2 测试服务器）。

验证：
- redis-py 连接、PING、pipeline 列表/滑动窗口命令与健康状态；
- 会话历史来自 Redis（默认 TTL/裁剪）、指纹不一致可识别；
- Redis 进程停止后自动降级内存（不失败请求、health degraded）；
- Redis 恢复后冷却期结束自动重连（health 回到 backend=redis）。

这些测试不依赖系统安装 Redis，也不依赖 Docker。
"""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from tests.mini_redis import MiniRedis
from tests.utils import make_payload


def test_redis_mode_session_windows_degrade_and_recover(make_app):
    server = MiniRedis().start()
    new_server: MiniRedis | None = None
    try:
        app, _settings = make_app(
            redis_url=f"redis://127.0.0.1:{server.port}/0",
            redis_socket_timeout_seconds=1.0,
            redis_connect_timeout_seconds=1.0,
            redis_retry_interval_seconds=0.3,
            session_max_entries=3,
            session_ttl_seconds=60,
        )
        sid = "s-redis-live"
        ip = "203.0.113.150"
        with TestClient(app) as client:
            health = client.get("/healthz").json()
            assert health["status"] == "ok", health
            assert health["redis"]["status"] == "ok"
            assert health["redis"]["backend"] == "redis"
            assert health["degraded"] is False

            # 第 1 次：正常请求，写入 Redis 会话与频率计数
            r1 = client.post(
                "/v1/risk/score",
                json=make_payload(session_id=sid, ip=ip, fingerprint_hash="fp-r1", timestamp=1760000000),
            )
            assert r1.status_code == 200, r1.text
            assert r1.json()["degraded"] is False
            assert r1.json()["action"] == "allow"

            # 第 2 次：同会话换指纹 -> 历史来自 Redis，应命中指纹不一致
            r2 = client.post(
                "/v1/risk/score",
                json=make_payload(session_id=sid, ip=ip, fingerprint_hash="fp-r2", timestamp=1760000002),
            )
            assert r2.status_code == 200, r2.text
            j2 = r2.json()
            assert "fingerprint_inconsistency" in j2["reasons"], j2
            assert j2["degraded"] is False

            # 第 3、4 次（保持指纹）：验证 LTRIM 只保留最近 3 条
            for idx in (3, 4):
                r = client.post(
                    "/v1/risk/score",
                    json=make_payload(session_id=sid, ip=ip, fingerprint_hash="fp-r2", timestamp=1760000000 + idx),
                )
                assert r.status_code == 200
                assert r.json()["degraded"] is False

            session_key = f"risk:session:{sid}"
            assert session_key in server.lists, list(server.lists)
            assert len(server.lists[session_key]) == 3
            assert session_key in server.expires  # 设置了 TTL
            # 滑动窗口 ZSET 已写入（IP/UA 的 burst 与 rate 计数）
            rate_keys = [key for key in server.zsets if key.startswith("risk:rate:")]
            assert len(rate_keys) >= 4, list(server.zsets)
            assert any("ip:burst" in key for key in rate_keys)
            assert any("ua:rate" in key for key in rate_keys)
            # 每个 rate 桶都设置了过期时间
            assert all(key in server.expires for key in rate_keys)

            metrics = client.get("/metrics").text
            assert "risk_redis_up 1" in metrics
            assert "risk_redis_degraded 0" in metrics

            # 停掉 Redis：下一次请求自动降级内存，不失败
            server.stop()
            time.sleep(0.08)
            r_down = client.post(
                "/v1/risk/score",
                json=make_payload(session_id="s-redis-down", ip="203.0.113.151", fingerprint_hash="fp-down", timestamp=1760000010),
            )
            assert r_down.status_code == 200, r_down.text
            down = r_down.json()
            assert down["action"] == "allow"
            assert down["degraded"] is True

            health_down = client.get("/healthz").json()
            assert health_down["status"] == "degraded"
            assert health_down["redis"]["status"] == "degraded"
            assert health_down["redis"]["backend"] == "memory"
            assert health_down["redis"]["warning"]
            metrics_down = client.get("/metrics").text
            assert "risk_redis_degraded 1" in metrics_down
            assert "risk_redis_up 0" in metrics_down
            assert "risk_redis_fallbacks_total" in metrics_down

            # 用同一端口重启 Redis；冷却期后自动恢复
            new_server = MiniRedis(port=server.port).start()
            time.sleep(0.45)
            health_up = client.get("/healthz").json()
            assert health_up["redis"]["status"] == "ok", health_up["redis"]
            assert health_up["redis"]["backend"] == "redis"
            assert health_up["status"] == "ok"

            # 恢复后评分重新走 Redis，degraded=false
            r_up = client.post(
                "/v1/risk/score",
                json=make_payload(session_id="s-redis-up", ip="203.0.113.152", fingerprint_hash="fp-up", timestamp=1760000020),
            )
            assert r_up.status_code == 200, r_up.text
            assert r_up.json()["degraded"] is False
            assert any(key.startswith("risk:session:s-redis-up") for key in new_server.lists)
    finally:
        try:
            server.stop()
        except Exception:
            pass
        if new_server is not None:
            try:
                new_server.stop()
            except Exception:
                pass
