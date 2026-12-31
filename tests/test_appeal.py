"""申诉流程测试：提交、查询、附件、人机校验、蜜罐、限流与错误格式。"""

from __future__ import annotations

import re

from tests.utils import assert_error_shape, login_admin, make_payload

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
PDF_BYTES = b"%PDF-1.4\n% demo evidence\n"


def _make_decision(client, **overrides):
    payload = make_payload(session_id=overrides.pop("session_id", "s-appeal"), **overrides)
    response = client.post("/v1/risk/score", json=payload)
    assert response.status_code == 200, response.text
    return response.json()["request_id"]


def _submit_json(client, request_id: str, **overrides):
    data = {
        "request_id": request_id,
        "contact": "user@example.com",
        "description": "我当时在正常浏览商品列表，可能因为刷新较快被误拦截，请帮忙复核。",
    }
    data.update(overrides)
    return client.post("/v1/appeal", json=data)


def test_submit_appeal_json_and_query(client):
    request_id = _make_decision(client)
    response = _submit_json(client, request_id)
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["request_id"].startswith("req-")
    assert data["appealed_request_id"] == request_id
    assert re.fullmatch(r"AP-\d{8}-[A-Z0-9]{6}", data["ticket_id"])
    assert data["status"] == "pending"
    assert data["status_label"] == "待处理"
    assert data["expected_response_hours"] == 48
    assert data["query_url"] == f"/v1/appeal/{data['ticket_id']}"
    assert data["appeal_page_url"] == f"/appeal?ticket={data['ticket_id']}"
    assert response.headers["Location"] == f"/v1/appeal/{data['ticket_id']}"
    assert response.headers["X-Request-ID"] == data["request_id"]
    ticket = data["ticket_id"]

    query = client.get(f"/v1/appeal/{ticket}")
    assert query.status_code == 200
    info = query.json()
    assert info["ticket_id"] == ticket
    assert info["appealed_request_id"] == request_id
    assert info["status"] == "pending"
    assert "等待安全团队审核" in info["message"]
    # 公开查询不得泄露联系方式、审核人、内部备注
    assert "contact" not in info
    assert "reviewer" not in info
    assert "review_note" not in info
    assert "user@example.com" not in query.text
    # 小写工单号也兼容
    assert client.get(f"/v1/appeal/{ticket.lower()}").status_code == 200

    # 管理端可见完整工单与关联判定
    login_admin(client)
    admin_detail = client.get(f"/admin/api/appeals/{ticket}")
    assert admin_detail.status_code == 200
    appeal = admin_detail.json()["appeal"]
    assert appeal["contact"] == "user@example.com"
    assert appeal["decision"]["request_id"] == request_id
    assert appeal["decision"]["action"] == "allow"
    assert appeal["evidence"] == []


def test_unknown_request_id_still_accepted_for_manual_review(client):
    """找不到判定记录时仍允许提交申诉（人工核实），管理端 decision 为 null。"""
    response = _submit_json(client, "req-manual-check-001")
    assert response.status_code == 201, response.text
    ticket = response.json()["ticket_id"]
    login_admin(client)
    detail = client.get(f"/admin/api/appeals/{ticket}").json()["appeal"]
    assert detail["decision"] is None
    # 此时审核放行不应崩溃，也不产生白名单
    review = client.post(f"/admin/review/{ticket}", json={"action": "release", "note": "人工核实"})
    assert review.status_code == 200, review.text
    assert review.json()["allowlist"] is None
    assert review.json()["status"] == "released"


def test_multipart_evidence_upload_and_download(client, app):
    request_id = _make_decision(client)
    response = client.post(
        "/v1/appeal",
        data={
            "request_id": request_id,
            "contact": "13800138000",
            "description": "附上被拦截时的页面截图，请帮忙核实，谢谢。",
            "website": "",
        },
        files=[
            ("evidence", ("screen shot.png", PNG_BYTES, "image/png")),
            ("evidence", ("说明.pdf", PDF_BYTES, "application/pdf")),
        ],
    )
    assert response.status_code == 201, response.text
    ticket = response.json()["ticket_id"]

    login_admin(client)
    detail = client.get(f"/admin/api/appeals/{ticket}").json()["appeal"]
    assert len(detail["evidence"]) == 2
    first = detail["evidence"][0]
    assert first["content_type"] == "image/png"
    assert first["size"] == len(PNG_BYTES)
    assert first["download_url"].startswith(f"/admin/api/appeals/{ticket}/evidence/ev-")
    assert "stored_name" not in first

    # 下载证据（管理端）
    download = client.get(first["download_url"])
    assert download.status_code == 200
    assert download.content == PNG_BYTES
    assert "attachment" in download.headers.get("content-disposition", "").lower()
    assert download.headers["X-Content-Type-Options"] == "nosniff"

    # 未登录无法下载
    client.post("/admin/logout")
    denied = client.get(first["download_url"])
    assert_error_shape(denied, status=401, code="ADMIN_AUTH_REQUIRED")


def test_evidence_rejections(client):
    request_id = _make_decision(client)
    base = {
        "request_id": request_id,
        "contact": "user@example.com",
        "description": "上传了不合规的附件用于测试拒绝逻辑。",
    }
    # 伪装成图片的脚本 -> 魔数不符
    bad = client.post(
        "/v1/appeal",
        data=base,
        files=[("evidence", ("evil.png", b"<script>alert(1)</script>", "image/png"))],
    )
    assert_error_shape(bad, status=400, code="INVALID_EVIDENCE")
    # 超过 3 个附件
    too_many = client.post(
        "/v1/appeal",
        data=base,
        files=[("evidence", (f"shot{i}.png", PNG_BYTES, "image/png")) for i in range(4)],
    )
    assert_error_shape(too_many, status=400, code="INVALID_EVIDENCE")


def test_evidence_too_large(make_app):
    app, _settings = make_app(max_evidence_file_bytes=1024, max_appeal_body_bytes=64 * 1024, appeal_rate_limit=20)
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        request_id = _make_decision(client)
        big_png = PNG_BYTES + b"\x00" * 2048
        response = client.post(
            "/v1/appeal",
            data={
                "request_id": request_id,
                "contact": "user@example.com",
                "description": "附件超过大小限制时应当给出明确提示。",
            },
            files=[("evidence", ("big.png", big_png, "image/png"))],
        )
        error = assert_error_shape(response, status=413, code="PAYLOAD_TOO_LARGE")
        assert "1KB" in error["user_action"]
        assert "压缩" in error["user_action"]


def test_challenge_and_honeypot_when_required(make_app):
    app, _settings = make_app(appeal_challenge_required=True, appeal_rate_limit=20)
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        request_id = _make_decision(client)
        # 未完成人机校验
        missing = _submit_json(client, request_id)
        assert_error_shape(missing, status=400, code="HUMAN_CHECK_REQUIRED")
        # 蜜罐命中
        honeypot = _submit_json(client, request_id, website="https://spam.example")
        assert_error_shape(honeypot, status=400, code="INVALID_REQUEST")

        challenge = client.get("/v1/appeal/challenge")
        assert challenge.status_code == 200
        ch = challenge.json()
        match = re.search(r"(\d+)\s*\+\s*(\d+)", ch["question"])
        assert match, ch
        answer = str(int(match.group(1)) + int(match.group(2)))

        # 错误答案 -> 失败且 challenge 被一次性消费
        wrong = _submit_json(
            client, request_id, challenge_id=ch["challenge_id"], challenge_answer="999"
        )
        assert_error_shape(wrong, status=400, code="HUMAN_CHECK_FAILED")

        challenge2 = client.get("/v1/appeal/challenge").json()
        match2 = re.search(r"(\d+)\s*\+\s*(\d+)", challenge2["question"])
        answer2 = str(int(match2.group(1)) + int(match2.group(2)))
        ok = _submit_json(
            client, request_id, challenge_id=challenge2["challenge_id"], challenge_answer=answer2
        )
        assert ok.status_code == 201, ok.text
        # 同一 challenge 重放 -> 失败
        replay = _submit_json(
            client, request_id, challenge_id=challenge2["challenge_id"], challenge_answer=answer2
        )
        assert_error_shape(replay, status=400, code="HUMAN_CHECK_FAILED")


def test_appeal_submit_rate_limit(make_app):
    app, _settings = make_app(appeal_rate_limit=2, appeal_rate_window_seconds=60)
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        request_id = _make_decision(client)
        first = _submit_json(client, request_id)
        second = _submit_json(client, request_id)
        assert first.status_code == 201 and second.status_code == 201
        third = _submit_json(client, request_id)
        error = assert_error_shape(third, status=429, code="RATE_LIMITED")
        assert error["retry_after"] == 60
        assert error["appeal_url"] == "/appeal"
        assert third.headers["Retry-After"] == "60"


def test_appeal_validation_and_lookup_errors(client):
    request_id = _make_decision(client)
    bad = _submit_json(client, request_id, contact="ab", description="短")
    err = assert_error_shape(bad, status=400, code="INVALID_REQUEST")
    assert "联系方式" in err["user_action"]

    # JSON 语法错误
    raw = client.post(
        "/v1/appeal",
        content=b"{not-json",
        headers={"Content-Type": "application/json"},
    )
    assert_error_shape(raw, status=400, code="INVALID_JSON")

    # 不支持的 Content-Type
    unsupported = client.post("/v1/appeal", content=b"x=1", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert_error_shape(unsupported, status=415, code="UNSUPPORTED_MEDIA_TYPE")

    # 工单号格式错误 / 不存在
    assert_error_shape(client.get("/v1/appeal/not-a-ticket"), status=400, code="INVALID_TICKET")
    assert_error_shape(client.get("/v1/appeal/AP-20261230-ZZZZZZ"), status=404, code="APPEAL_NOT_FOUND")


def test_appeal_field_aliases(client):
    """兼容 requestId / email / reason 及 files 附件字段别名（方便不同网关接入）。"""
    rid = _make_decision(client, session_id="s-appeal-alias", ip="203.0.113.140")
    resp = client.post(
        "/v1/appeal",
        json={
            "requestId": rid,
            "email": "alias@example.com",
            "reason": "使用别名字段提交的申诉说明，请帮忙人工复核。",
        },
    )
    assert resp.status_code == 201, resp.text
    ticket = resp.json()["ticket_id"]

    # multipart：files 别名 + email/reason 别名
    resp2 = client.post(
        "/v1/appeal",
        data={
            "request_id": rid,
            "email": "alias2@example.com",
            "reason": "使用 files 字段别名上传附件的申诉说明。",
        },
        files=[("files", ("alias.png", PNG_BYTES, "image/png"))],
    )
    assert resp2.status_code == 201, resp2.text
    ticket2 = resp2.json()["ticket_id"]

    login_admin(client)
    detail = client.get(f"/admin/api/appeals/{ticket}").json()["appeal"]
    assert detail["contact"] == "alias@example.com"
    assert "别名" in detail["description"]
    detail2 = client.get(f"/admin/api/appeals/{ticket2}").json()["appeal"]
    assert detail2["contact"] == "alias2@example.com"
    assert len(detail2["evidence"]) == 1
    assert detail2["evidence"][0]["content_type"] == "image/png"
