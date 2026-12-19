# QsigNT-DeepSuki

把 [DeepSuki-QSign](https://github.com/xiaojiang233/DeepSukiQQNT) 的 HTTP 契约桥到 [QsigNT](https://github.com/PenguinRev/QsigNT-Public)。只做协议翻译，签名仍由 QsigNT 完成。

| 端点 | 行为 |
| --- | --- |
| `POST /sign` | 校验后转发到 `POST /api/sign/sec-sign` |
| `GET /healthz` | 探测上游 `GET /health` |
| `POST /channel/*` | `404`，客户端软降级继续登录 |

| DeepSuki | QsigNT | 说明 |
| --- | --- | --- |
| `cmd` | `command` | `[A-Za-z0-9_.:-]`，1~192 字符 |
| `seq` | `seq` | 取低 32 位 |
| `src` | `body` | 十六进制，偶数长度，小写 |
| `uin` | `uin` | 十进制，缺省 `"0"` |
| `machine_id` / `qimei` | — | 只校验，不转发、不留存 |

响应 `{value:{sign,token,extra}, channel_requests}` ↔ `{code, message, value:{sec_sign, sec_token, sec_extra}}`。

## 运行

```sh
uv sync
uv run python -m qsignt_deepsuki --upstream http://127.0.0.1:8080 --port 18080
```

DeepSuki 侧：

```json
{ "qq": { "sign_url": "http://127.0.0.1:18080/sign" } }
```

`sign_url` 必须以 `/sign` 结尾。

## 配置

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `QSIGNT_UPSTREAM_URL` | `http://127.0.0.1:8080` | QsigNT 基址 |
| `QSIGNT_UPSTREAM_TOKEN` | 空 | 访问 QsigNT 的 Bearer |
| `QSIGNT_BRIDGE_TOKEN` / `DEEPSUKI_QSIGN_API_TOKEN` | 空 | 本服务要求的 Bearer，留空不鉴权 |
| `QSIGNT_UPSTREAM_TIMEOUT` | `10` | 上游超时秒数 |

Key 需可打印 ASCII、无空格、不超过 512 字符。

错误一律 `{"error": "..."}`：400 校验失败、401 鉴权、404 通道与未知路径、413 超 4 MiB、502 上游失败、503 上游不健康。

## 测试

```sh
uv run --extra test pytest
```
