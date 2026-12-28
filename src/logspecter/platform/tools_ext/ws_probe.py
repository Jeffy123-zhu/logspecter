"""Dependency-free WebSocket handshake/Origin probe (stdlib socket + ssl)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import socket
import ssl
import struct
from typing import Any, ClassVar
from urllib.parse import urlsplit

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    clamp_int,
    header_names,
    record_weak_signal,
)

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def encode_client_frame(payload: bytes, opcode: int = 1) -> bytes:
    """Masked client frame (RFC 6455 requires client->server masking)."""
    mask = os.urandom(4)
    length = len(payload)
    head = bytearray([0x80 | opcode])
    if length < 126:
        head.append(0x80 | length)
    elif length < 65536:
        head.append(0x80 | 126)
        head.extend(struct.pack("!H", length))
    else:
        head.append(0x80 | 127)
        head.extend(struct.pack("!Q", length))
    head.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(head) + masked


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def read_server_frame(sock: socket.socket, *, max_payload: int = 65_536) -> tuple[bool, int, bytes]:
    h = _recv_exact(sock, 2)
    fin = bool(h[0] & 0x80)
    opcode = h[0] & 0x0F
    masked = bool(h[1] & 0x80)
    length = h[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
    if length > max_payload:
        raise ValueError(f"frame too large: {length}")
    mask = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, length) if length else b""
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload


def _read_message(sock: socket.socket, *, max_payload: int = 65_536) -> str | None:
    """Read one complete text/binary message, answering ping with pong."""
    chunks: list[bytes] = []
    total = 0
    while True:
        fin, opcode, payload = read_server_frame(sock, max_payload=max_payload)
        if opcode == 8:  # close
            return None
        if opcode == 9:  # ping -> pong
            sock.sendall(encode_client_frame(payload, opcode=10))
            continue
        if opcode == 10:  # pong
            continue
        if opcode in {1, 2, 0}:
            chunks.append(payload)
            total += len(payload)
            if total > max_payload:
                raise ValueError("message too large")
            if fin:
                return b"".join(chunks).decode("utf-8", errors="replace")
            continue


class WsProbeTool(BaseTool):
    name = "ws_probe"
    category = "dast"
    description = (
        "Raw WebSocket (ws:// or wss://) probe for CSWSH / weak Origin enforcement and "
        "unauthorized subscriptions. Performs real RFC6455 handshakes with a same-origin baseline "
        "and attacker/null Origin values using supplied cookies/headers; reports which origins are "
        "accepted and optionally sends explicitly allowed messages to observe subscription data. "
        "No third-party websocket library is required."
    )
    description_zh = (
        "原生 WebSocket 探测：用 RFC6455 握手比较同源基线与恶意/null Origin 是否被接受（CSWSH 候选），"
        "可带 Cookie/Authorization；显式 allow_send=true 时可发送消息观察未授权订阅回包。无需 websockets 库。"
    )
    binary = None
    install_hint = ""
    timeout_seconds = 35
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "ws:// or wss:// endpoint",
            },  # NOSONAR: probe scheme
            "origins": {
                "type": "array",
                "items": {"type": "string"},
                "default": ["https://evil.example", "null"],
                "description": "Foreign Origin values to test (max 8)",
            },
            "headers": {
                "type": "object",
                "default": {},
                "description": "Extra handshake headers, e.g. Cookie/Authorization (values never echoed)",
            },
            "subprotocols": {"type": "array", "items": {"type": "string"}, "default": []},
            "messages": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Optional text frames to send after an accepted handshake (requires allow_send=true)",
            },
            "allow_send": {"type": "boolean", "default": False},
            "wait_seconds": {
                "type": "number",
                "default": 2.0,
                "description": "Per-connection read timeout (0.3-6s)",
            },
            "timeout": {
                "type": "number",
                "default": 8.0,
                "description": "Connect/handshake timeout (2-15s)",
            },
            "max_messages": {"type": "integer", "default": 3},
        },
        "required": ["url"],
    }

    def _handshake(
        self,
        url: str,
        origin: str | None,
        headers: dict[str, str],
        subprotocols: list[str],
        timeout: float,
    ) -> dict[str, Any]:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        host_header = (
            host
            if (scheme == "ws" and port == 80) or (scheme == "wss" and port == 443)
            else f"{host}:{port}"
        )
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_header}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
            "User-Agent: LogSpecter-WsProbe/1.0",
        ]
        if origin is not None:
            lines.append(f"Origin: {origin}")
        if subprotocols:
            lines.append("Sec-WebSocket-Protocol: " + ", ".join(subprotocols[:5]))
        for k, v in headers.items():
            if str(k).lower() in {
                "host",
                "upgrade",
                "connection",
                "sec-websocket-key",
                "sec-websocket-version",
                "origin",
            }:
                continue
            lines.append(f"{k}: {v}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
        out: dict[str, Any] = {
            "origin": origin,
            "accepted": False,
            "status_code": 0,
            "response_headers": {},
            "error": "",
            "sock": None,
            "subprotocol": "",
        }
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            if scheme == "wss":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(raw)
            buf = bytearray()
            while b"\r\n\r\n" not in buf and len(buf) < 16_384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            head = bytes(buf).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            hlines = head.split("\r\n")
            status = 0
            if hlines:
                parts = hlines[0].split(" ", 2)
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            rh: dict[str, str] = {}
            for line in hlines[1:]:
                if ":" in line:
                    k, _, v = line.partition(":")
                    rh[k.strip().lower()] = v.strip()
            expected_accept = base64.b64encode(
                hashlib.sha1((key + _GUID).encode("ascii"), usedforsecurity=False).digest()
            ).decode("ascii")
            valid_accept = rh.get("sec-websocket-accept", "") == expected_accept
            out["status_code"] = status
            out["accepted"] = bool(status == 101 and valid_accept)
            out["response_headers"] = {
                k: self.redact_text(v)[:200]
                for k, v in rh.items()
                if k
                in {
                    "server",
                    "upgrade",
                    "connection",
                    "sec-websocket-protocol",
                    "sec-websocket-accept",
                    "location",
                }
            }
            out["subprotocol"] = rh.get("sec-websocket-protocol", "")
            if not out["accepted"] and status == 101:
                out["error"] = "101 but Sec-WebSocket-Accept mismatch"
            if not out["accepted"]:
                sock.close()
                sock = None
            else:
                out["sock"] = sock
        except Exception as exc:
            out["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        return out

    def _interact(
        self, sock: socket.socket, messages: list[str], wait_seconds: float, max_messages: int
    ) -> dict[str, Any]:
        received: list[dict[str, Any]] = []
        errors: list[str] = []
        sock.settimeout(wait_seconds)
        try:
            for msg in messages[:5]:
                sock.sendall(encode_client_frame(msg.encode("utf-8"), opcode=1))
            for _ in range(max(1, min(10, max_messages))):
                text = _read_message(sock)
                if text is None:
                    break
                received.append({"length": len(text), "sample": self.redact_text(text[:400])})
        except TimeoutError:
            pass
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {str(exc)[:120]}")
        finally:
            with contextlib.suppress(OSError):
                sock.sendall(encode_client_frame(struct.pack("!H", 1000), opcode=8))
            with contextlib.suppress(OSError):
                sock.close()
        return {
            "sent_count": min(len(messages), 5),
            "received_count": len(received),
            "received": received,
            "errors": errors,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"ws", "wss"} or not parsed.hostname:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "url 必须是 ws:// 或 wss:// 地址",
            }
        headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items() if v is not None}
        subprotocols = [str(s) for s in (args.get("subprotocols") or []) if str(s).strip()]
        messages = [str(m) for m in (args.get("messages") or []) if str(m)]
        allow_send = bool(args.get("allow_send", False))
        if messages and not allow_send:
            return {
                "status": "blocked_by_policy",
                "tool": self.name,
                "exit_code": 3,
                "blocked_by_policy": True,
                "reason": "发送 WebSocket 消息需要显式 allow_send=true；仅握手探测无需发送",
            }
        raw_origins = args.get("origins")
        foreign_origins = (
            [str(o) for o in raw_origins]
            if isinstance(raw_origins, list) and raw_origins
            else ["https://evil.example", "null"]
        )
        foreign_origins = list(dict.fromkeys(foreign_origins))[:8]
        timeout = clamp_float(args.get("timeout"), 8.0, 2.0, 15.0)
        wait_seconds = clamp_float(args.get("wait_seconds"), 2.0, 0.3, 6.0)
        max_messages = clamp_int(args.get("max_messages"), 3, 1, 10)
        baseline_origin = (
            ("https://" if parsed.scheme.lower() == "wss" else "http://")
            + (parsed.hostname or "")
            + (f":{parsed.port}" if parsed.port else "")
        )

        def try_origin(origin: str | None, is_baseline: bool) -> dict[str, Any]:
            hs = self._handshake(url, origin, headers, subprotocols, timeout)
            sock = hs.pop("sock", None)
            row: dict[str, Any] = {"baseline": is_baseline, **hs}
            if sock is not None:
                if messages:
                    row["interaction"] = self._interact(sock, messages, wait_seconds, max_messages)
                else:
                    try:
                        sock.settimeout(min(0.8, wait_seconds))
                        text = _read_message(sock)
                        row["unsolicited_message"] = (
                            None
                            if text is None
                            else {"length": len(text), "sample": self.redact_text(text[:400])}
                        )
                    except TimeoutError:
                        pass
                    except Exception as exc:
                        row["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
                    finally:
                        try:
                            sock.sendall(encode_client_frame(struct.pack("!H", 1000), opcode=8))
                            sock.close()
                        except OSError:
                            pass
            return row

        baseline = try_origin(baseline_origin, True)
        foreign_rows = [try_origin(origin, False) for origin in foreign_origins]
        accepted_foreign = [r for r in foreign_rows if r["accepted"]]
        data_received = any(
            int((r.get("interaction") or {}).get("received_count") or 0) > 0
            or r.get("unsolicited_message")
            for r in accepted_foreign
        )
        candidate = bool(accepted_foreign)
        cred_names = [
            n
            for n in header_names(headers)
            if n in {"cookie", "authorization", "sec-websocket-protocol"}
        ]
        if candidate:
            confidence = "high" if data_received else ("medium" if cred_names else "low")
            record_weak_signal(
                ctx,
                tool=self.name,
                signal_type="websocket_origin_not_enforced",
                location=url,
                summary=f"WebSocket accepted foreign Origin(s): {', '.join(r['origin'] or '<none>' for r in accepted_foreign[:4])}",
                evidence={
                    "url": url,
                    "baseline_origin": baseline_origin,
                    "baseline_accepted": baseline["accepted"],
                    "accepted_foreign_origins": [r["origin"] for r in accepted_foreign],
                    "credential_header_names": cred_names,
                    "data_received": data_received,
                },
            )
        else:
            confidence = "none"
        return {
            "status": "success",
            "tool": self.name,
            "url": url,
            "baseline_origin": baseline_origin,
            "baseline": baseline,
            "foreign_tests": foreign_rows,
            "candidate_cswsh": candidate,
            "data_received_with_foreign_origin": data_received,
            "confidence": confidence,
            "credential_header_names": cred_names,
            "header_names": header_names(headers),
            "findings_count": 1 if candidate else 0,
            "next_tool_hints": [
                {
                    "tool": "http_replay" if not candidate else "create_hypothesis",
                    "reason": "仅当带登录态 Cookie 的跨源握手被接受且能收到订阅数据时，转假设板由 Critic 复核为 CSWSH；单独接受 Origin 只算候选。",
                },
            ],
        }
