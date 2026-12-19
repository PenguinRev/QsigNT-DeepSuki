"""HTTP 层的端到端测试：用 httpx.MockTransport 假扮 QsigNT。"""

from __future__ import annotations

import json
import unittest

import httpx
from starlette.testclient import TestClient

from qsignt_deepsuki.app import create_app
from qsignt_deepsuki.config import Settings

UPSTREAM = "http://upstream.test"


def make_settings(**overrides) -> Settings:
    base = dict(upstream_url=UPSTREAM, timeout=5.0)
    base.update(overrides)
    return Settings(**base)


def make_transport(record: list[httpx.Request], *, sign_status: int = 200, sign_body=None,
                   health_status: int = 200, health_body=None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        record.append(request)
        if request.url.path == "/api/sign/sec-sign":
            if sign_body is not None:
                return httpx.Response(sign_status, json=sign_body)
            return httpx.Response(
                sign_status,
                json={"code": 0, "message": "", "value": {"sec_sign": "AABB", "sec_token": "", "sec_extra": "CCDD"}},
            )
        if request.url.path == "/health":
            if health_body is not None:
                return httpx.Response(health_status, json=health_body)
            return httpx.Response(health_status, json={"status": "ok", "version": "1.1.0", "calls": 3})
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


class SignEndpointTest(unittest.TestCase):
    def test_sign_maps_request_and_response(self):
        record: list[httpx.Request] = []
        app = create_app(make_settings(), transport=make_transport(record))
        with TestClient(app) as client:
            response = client.post(
                "/sign",
                json={
                    "cmd": "wtlogin.trans_emp",
                    "seq": 4096,
                    "src": "00112233",
                    "uin": 10001,
                    "machine_id": "000102030405060708090a0b0c0d0e0f",
                    "qimei": "qimei_01",
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"value": {"sign": "aabb", "token": "", "extra": "ccdd"}, "channel_requests": []},
        )
        self.assertEqual(len(record), 1)
        forwarded = json.loads(record[0].content)
        self.assertEqual(
            forwarded,
            {"uin": "10001", "command": "wtlogin.trans_emp", "seq": 4096, "body": "00112233"},
        )

    def test_sign_defaults_uin_to_zero(self):
        record: list[httpx.Request] = []
        app = create_app(make_settings(), transport=make_transport(record))
        with TestClient(app) as client:
            response = client.post("/sign", json={"cmd": "a.b", "seq": 0, "src": ""})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(record[0].content)["uin"], "0")

    def test_sign_rejects_bad_cmd(self):
        record: list[httpx.Request] = []
        app = create_app(make_settings(), transport=make_transport(record))
        with TestClient(app) as client:
            response = client.post("/sign", json={"cmd": "bad cmd", "seq": 0})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "bad request: invalid cmd"})
        self.assertEqual(record, [])

    def test_sign_rejects_bad_json(self):
        app = create_app(make_settings(), transport=make_transport([]))
        with TestClient(app) as client:
            response = client.post("/sign", content=b"{", headers={"content-type": "application/json"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("bad request", response.json()["error"])

    def test_sign_upstream_error_code(self):
        app = create_app(
            make_settings(),
            transport=make_transport([], sign_body={"code": -1, "message": "签名失败: x", "value": {}}),
        )
        with TestClient(app) as client:
            response = client.post("/sign", json={"cmd": "a.b", "seq": 0})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json(), {"error": "签名失败: x"})

    def test_sign_upstream_http_error(self):
        app = create_app(make_settings(), transport=make_transport([], sign_status=500, sign_body={"error": "boom"}))
        with TestClient(app) as client:
            response = client.post("/sign", json={"cmd": "a.b", "seq": 0})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json(), {"error": "upstream HTTP 500"})

    def test_sign_upstream_empty_payload(self):
        app = create_app(
            make_settings(),
            transport=make_transport(
                [], sign_body={"code": 0, "value": {"sec_sign": "", "sec_token": "", "sec_extra": ""}}
            ),
        )
        with TestClient(app) as client:
            response = client.post("/sign", json={"cmd": "a.b", "seq": 0})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json(), {"error": "empty sign payload"})

    def test_sign_body_too_large(self):
        app = create_app(make_settings(max_body_bytes=16), transport=make_transport([]))
        with TestClient(app) as client:
            response = client.post("/sign", json={"cmd": "a.b", "seq": 0, "src": "00" * 64})
        self.assertEqual(response.status_code, 413)


class AuthTest(unittest.TestCase):
    def test_requires_bearer_when_token_set(self):
        app = create_app(make_settings(bridge_token="s3cret"), transport=make_transport([]))
        with TestClient(app) as client:
            self.assertEqual(client.post("/sign", json={"cmd": "a.b", "seq": 0}).status_code, 401)
            self.assertEqual(
                client.post("/sign", json={"cmd": "a.b", "seq": 0}, headers={"Authorization": "Bearer nope"}).status_code,
                401,
            )
            ok = client.post("/sign", json={"cmd": "a.b", "seq": 0}, headers={"Authorization": "Bearer s3cret"})
            self.assertEqual(ok.status_code, 200)

    def test_open_when_token_empty(self):
        app = create_app(make_settings(), transport=make_transport([]))
        with TestClient(app) as client:
            self.assertEqual(client.post("/sign", json={"cmd": "a.b", "seq": 0}).status_code, 200)


class ChannelTest(unittest.TestCase):
    def test_channel_endpoints_report_unsupported(self):
        app = create_app(make_settings(), transport=make_transport([]))
        with TestClient(app) as client:
            for action in ("session", "complete", "poll", "close"):
                response = client.post(f"/channel/{action}", json={})
                self.assertEqual(response.status_code, 404)
                self.assertEqual(response.json(), {"error": "channel not supported"})


class HealthTest(unittest.TestCase):
    def test_healthz_reports_upstream(self):
        app = create_app(make_settings(), transport=make_transport([]))
        with TestClient(app) as client:
            response = client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["ok"])
        self.assertFalse(body["channel_supported"])
        self.assertEqual(body["upstream"]["version"], "1.1.0")

    def test_healthz_when_upstream_down(self):
        app = create_app(make_settings(), transport=make_transport([], health_status=503, health_body={"error": "x"}))
        with TestClient(app) as client:
            response = client.get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.json()["ok"])

    def test_healthz_when_upstream_unreachable(self):
        def boom(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        app = create_app(make_settings(), transport=httpx.MockTransport(boom))
        with TestClient(app) as client:
            response = client.get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertIn("unreachable", response.json()["upstream"]["error"])


if __name__ == "__main__":
    unittest.main()

class ChannelFallbackTest(unittest.TestCase):
    """DeepSuki 客户端把 404/405 当作“不支持”，这里锁死这个契约。"""

    def setUp(self):
        self.record: list[httpx.Request] = []
        self.app = create_app(make_settings(), transport=make_transport(self.record))

    def test_all_channel_actions_return_404(self):
        with TestClient(self.app) as client:
            for action in ("session", "complete", "poll", "close"):
                response = client.post(f"/channel/{action}", json={"uin": "10001"})
                self.assertEqual(response.status_code, 404, action)
                self.assertEqual(response.json(), {"error": "channel not supported"}, action)

    def test_unknown_channel_action_returns_404(self):
        with TestClient(self.app) as client:
            response = client.post("/channel/nope", json={})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"error": "not found"})

    def test_channel_never_touches_upstream(self):
        with TestClient(self.app) as client:
            client.post("/channel/session", json={"uin": "10001"})
            client.post("/channel/poll", json={})
        self.assertEqual(self.record, [])

    def test_prefixed_channel_path_still_404(self):
        # sign_url 带路径前缀时，客户端推导出的是 /api/channel/*，同样必须是 404。
        with TestClient(self.app) as client:
            response = client.post("/api/channel/session", json={})
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.json())

    def test_unknown_path_uses_error_shape(self):
        with TestClient(self.app) as client:
            response = client.get("/nope")
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.json())
