"""Low-noise differential injection confirmation probe (boolean / error / SSTI / timing / OAST)."""

from __future__ import annotations

import asyncio
import copy
import json
import re
import time
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    clamp_int,
    http_exchange,
    median,
    record_weak_signal,
    valid_http_url,
)
from logspecter.platform.tools_ext.http_replay import load_httpx

_SSTI_PAYLOADS = (
    ("jinja_twig", "{{7*7919}}"),
    ("freemarker", "${7*7919}"),
    ("erb_ejs", "<%= 7*7919 %>"),
    ("jsp_el", "#{7*7919}"),
)
_SSTI_PRODUCT = str(7 * 7919)
_ERROR_PAYLOADS = ("'", '"', "')", "\\", "{{7*7919}}", "${7*7919}")
_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sqlstate", re.compile(r"SQLSTATE\[[0-9A-Z]{5}\]", re.I)),
    (
        "mysql_syntax",
        re.compile(
            r"You have an error in your SQL syntax|mysqli?_fetch|mysql_num_rows|SQLite3::SQLException",
            re.I,
        ),
    ),
    (
        "pg_syntax",
        re.compile(
            r"PG::SyntaxError|psycopg2\.errors|unterminated quoted string at or near|org\.postgresql\.util\.PSQLException",
            re.I,
        ),
    ),
    ("oracle_error", re.compile(r"ORA-\d{4,5}|oracle\.jdbc\.driver", re.I)),
    (
        "mssql_error",
        re.compile(
            r"Microsoft OLE DB Provider for SQL Server|Microsoft SQL Server.*?Unclosed quotation mark|com\.microsoft\.sqlserver",
            re.I,
        ),
    ),
    ("java_sql", re.compile(r"java\.sql\.SQLSyntaxErrorException|java\.sql\.SQLException", re.I)),
    (
        "template_error",
        re.compile(
            r"jinja2\.exceptions\.TemplateSyntaxError|TemplateSyntaxError|freemarker\.core\.|org\.apache\.velocity\.|ognl\.|javax\.el\.ELException|twig\.error|TemplateError",
            re.I,
        ),
    ),
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):", re.I)),
)
_BOOL_PAIRS = (
    ("sql_string", "' AND '1'='1", "' AND '1'='2"),
    ("sql_numeric", "1 AND 1=1", "1 AND 1=2"),
)
_TIME_PAYLOADS = {
    "mysql": "' OR SLEEP({d})-- -",
    "postgres": "'; SELECT pg_sleep({d})--",
    "mssql": "'; WAITFOR DELAY '0:0:{d}'--",
}


class InjectionDiffProbeTool(BaseTool):
    name = "injection_diff_probe"
    category = "dast"
    description = (
        "Low-noise differential confirmation for HIGH-VALUE parameters only. For each selected "
        "query/form/JSON parameter it runs: SQL boolean true/false differential, database/template "
        "error-stack fingerprints, multi-engine SSTI arithmetic evaluation (7*7919 -> 55433), and "
        "3x3 statistical time-based blind checks (SLEEP/pg_sleep/WAITFOR), optionally injecting an "
        "OAST callback URL (pass oast_url from oast_observer or oast_tag to auto-generate) and polling "
        "correlation hits. Candidates are weak signals for hypothesis/Critic confirmation, not auto-findings."
    )
    description_zh = (
        "高价值参数低噪差分注入确认：布尔真假差分、SQL/模板报错栈指纹、多引擎 SSTI 算术求值差分（7*7919→55433）、"
        "3×3 统计时间盲注；可带 oast_observer 回调 URL（oast_url 或 oast_tag）并在探测后轮询关联命中。"
        "输出为候选与证据链，不直接落 confirmed_vuln。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 75
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Authorized URL with candidate parameters"},
            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH"], "default": "GET"},
            "headers": {"type": "object", "default": {}},
            "body": {
                "type": "string",
                "default": "",
                "description": "Original request body (form-urlencoded or JSON object)",
            },
            "params": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Explicit high-value parameter names; empty = auto from query/body",
            },
            "checks": {
                "type": "array",
                "items": {"type": "string", "enum": ["boolean", "error", "ssti", "timing", "oast"]},
                "default": ["boolean", "error", "ssti", "timing"],
            },
            "max_params": {
                "type": "integer",
                "default": 3,
                "description": "Max parameters to probe (1-8)",
            },
            "time_delay": {
                "type": "number",
                "default": 1.5,
                "description": "Sleep seconds per timing payload (0.2-5)",
            },
            "timing_engines": {
                "type": "array",
                "items": {"type": "string", "enum": ["mysql", "postgres", "mssql"]},
                "default": ["mysql", "postgres"],
            },
            "timing_samples": {
                "type": "integer",
                "default": 3,
                "description": "Baseline and payload samples (fixed statistical design; 3 recommended, 2-4)",
            },
            "timeout": {"type": "number", "default": 8.0},
            "wall_timeout": {
                "type": "number",
                "default": 50.0,
                "description": "Whole probe wall-clock cap (10-65s)",
            },
            "oast_url": {
                "type": "string",
                "default": "",
                "description": "Unique callback URL from oast_observer(generate_callback)",
            },
            "oast_tag": {
                "type": "string",
                "default": "",
                "description": "If no oast_url: auto-generate via OastManager (requires interactsh-client)",
            },
            "oast_poll_wait": {
                "type": "number",
                "default": 3.0,
                "description": "Seconds to long-poll OAST hits after probing (0-15)",
            },
        },
        "required": ["url"],
    }

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(
                connect=min(5.0, timeout), read=timeout, write=min(8.0, timeout), pool=4.0
            ),
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": "LogSpecter-InjectionDiff/1.0", "Accept": "*/*"},
        )

    # ------------------------------------------------------------ request model
    def _model(self, args: dict[str, Any]) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        method = str(args.get("method") or "GET").strip().upper()
        parts = urlsplit(url)
        query_pairs = parse_qsl(parts.query, keep_blank_values=True)
        base_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items() if v is not None}
        ctype = next((v.lower() for k, v in headers.items() if k.lower() == "content-type"), "")
        body_text = str(args.get("body") or "")
        body_kind = ""
        body_data: Any = None
        if method != "GET" and body_text:
            is_json = "json" in ctype or (not ctype and body_text.lstrip().startswith(("{", "[")))
            if is_json:
                try:
                    parsed = json.loads(body_text)
                    if isinstance(parsed, dict):
                        body_kind, body_data = "json", parsed
                except ValueError:
                    pass
            if not body_kind:
                pairs = parse_qsl(body_text, keep_blank_values=True)
                if pairs or "form" in ctype or not ctype:
                    body_kind, body_data = "form", pairs
        return {
            "url": url,
            "method": method,
            "parts": parts,
            "query": query_pairs,
            "base_url": base_url,
            "headers": headers,
            "content_type": ctype,
            "body_text": body_text,
            "body_kind": body_kind,
            "body": body_data,
        }

    @staticmethod
    def _body_param_names(model: dict[str, Any]) -> list[str]:
        if model["body_kind"] == "json" and isinstance(model["body"], dict):
            return [str(k) for k in model["body"]]
        if model["body_kind"] == "form":
            return list(dict.fromkeys(str(k) for k, _ in model["body"]))
        return []

    def _select_params(self, args: dict[str, Any], model: dict[str, Any]) -> list[tuple[str, str]]:
        qnames = list(dict.fromkeys(str(k) for k, _ in model["query"]))
        bnames = self._body_param_names(model)
        raw = args.get("params")
        names = (
            [str(n).strip() for n in raw if str(n).strip()]
            if isinstance(raw, list) and raw
            else list(dict.fromkeys(qnames + bnames))
        )
        max_params = clamp_int(args.get("max_params"), 3, 1, 8)
        out: list[tuple[str, str]] = []
        for name in names:
            if name in qnames:
                out.append((name, "query"))
            elif name in bnames:
                out.append((name, model["body_kind"]))
            elif model["method"] == "GET":
                out.append((name, "query"))
            elif model["body_kind"] == "json":
                out.append((name, "json"))
            else:
                if model["body_kind"] == "":
                    model["body_kind"], model["body"] = "form", []
                out.append((name, "form"))
            if len(out) >= max_params:
                break
        return out

    def _build(
        self, model: dict[str, Any], name: str, location: str, value: str
    ) -> tuple[str, dict[str, str], bytes | None]:
        headers = dict(model["headers"])
        # Body-param mutations keep the original query string untouched.
        url = model["url"]
        content: bytes | None = None
        if location == "query":
            pairs = list(model["query"])
            replaced = False
            for i, (k, _) in enumerate(pairs):
                if k == name:
                    pairs[i] = (k, value)
                    replaced = True
                    break
            if not replaced:
                pairs.append((name, value))
            url = model["base_url"] + ("?" + urlencode(pairs, doseq=True) if pairs else "")
        elif location == "form":
            pairs = list(model["body"] or [])
            replaced = False
            for i, (k, _) in enumerate(pairs):
                if k == name:
                    pairs[i] = (k, value)
                    replaced = True
                    break
            if not replaced:
                pairs.append((name, value))
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            content = urlencode(pairs, doseq=True).encode("utf-8")
        elif location == "json":
            obj = copy.deepcopy(model["body"] if isinstance(model["body"], dict) else {})
            obj[name] = value
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
            content = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return url, headers, content

    # --------------------------------------------------------------- analysis
    def _error_hits(self, baseline_text: str, text: str) -> list[str]:
        hits: list[str] = []
        for label, pattern in _ERROR_PATTERNS:
            if pattern.search(baseline_text or ""):
                continue
            m = pattern.search(text or "")
            if m:
                start = max(0, m.start() - 60)
                hits.append(f"{label}:{self.redact_text(text[start : m.end() + 100])[:200]}")
        return hits

    async def _send(
        self,
        client: Any,
        model: dict[str, Any],
        name: str,
        location: str,
        value: str,
        timeout: float,
    ) -> tuple[dict[str, Any], float]:
        url, headers, content = self._build(model, name, location, value)
        t0 = time.perf_counter()
        res = await http_exchange(
            client,
            model["method"],
            url,
            headers=headers,
            content=content,
            timeout=timeout,
            max_bytes=196_608,
        )
        return res, (time.perf_counter() - t0) * 1000.0

    async def _probe(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        model = self._model(args)
        selected = self._select_params(args, model)
        if not selected:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "未找到可测参数；请提供带查询参数/表单/JSON body 的 URL，或用 params 显式指定",
            }
        checks_raw = args.get("checks")
        checks = (
            [str(c).lower() for c in checks_raw]
            if isinstance(checks_raw, list) and checks_raw
            else ["boolean", "error", "ssti", "timing"]
        )
        checks = [c for c in checks if c in {"boolean", "error", "ssti", "timing", "oast"}]
        timeout = clamp_float(args.get("timeout"), 8.0, 2.0, 20.0)
        wall = clamp_float(args.get("wall_timeout"), 50.0, 10.0, 65.0)
        delay = clamp_float(args.get("time_delay"), 1.5, 0.2, 5.0)
        samples = clamp_int(args.get("timing_samples"), 3, 2, 4)
        engines_raw = args.get("timing_engines")
        engines = (
            [str(e).lower() for e in engines_raw if str(e).lower() in _TIME_PAYLOADS]
            if isinstance(engines_raw, list) and engines_raw
            else ["mysql", "postgres"]
        )
        engines = list(dict.fromkeys(engines))[:3]
        started = time.perf_counter()
        deadline = started + wall
        oast_info: dict[str, Any] = {"used": False}
        callback_url = str(args.get("oast_url") or "").strip()
        oast_tag = str(args.get("oast_tag") or "").strip()
        if not callback_url and oast_tag and ("oast" in checks or "oast_url" in args):
            try:
                from logspecter.platform.tools_ext.oast_observer import get_manager

                gen = get_manager().generate_callback_url(
                    oast_tag,
                    wait_seconds=min(10.0, max(2.0, args.get("oast_poll_wait", 3.0))),
                    ctx=ctx,
                )
                oast_info["generate"] = {
                    k: gen.get(k)
                    for k in ("status", "session_id", "correlation_token", "error", "note")
                    if k in gen
                }
                if gen.get("status") == "success":
                    callback_url = str(gen.get("callback_url") or "")
                    oast_info.update(
                        {
                            "used": True,
                            "session_id": gen.get("session_id", ""),
                            "correlation_token": gen.get("correlation_token", ""),
                            "tag": oast_tag,
                        }
                    )
            except Exception as exc:
                oast_info["generate_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        if callback_url and "oast" not in checks:
            checks.append("oast")
        if callback_url:
            oast_info["used"] = True

        candidates: list[dict[str, Any]] = []
        tested: list[dict[str, Any]] = []
        requests_sent = 0
        timed_out = False
        baseline_url = model["url"]
        baseline_headers = dict(model["headers"])
        baseline_content = (
            model["body_text"].encode("utf-8")
            if model["method"] != "GET" and model["body_text"]
            else None
        )
        async with self._build_client(timeout=timeout) as client:
            base_res, base_ms = await self._send_raw(
                client, model["method"], baseline_url, baseline_headers, baseline_content, timeout
            )
            requests_sent += 1
            if not base_res.get("ok"):
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 1,
                    "error": f"基线请求失败: {base_res.get('error')}",
                    "requests_sent": requests_sent,
                }
            baseline_text = str(base_res.get("text") or "")
            base_summary = {
                "status_code": base_res.get("status_code", 0),
                "length": base_res.get("length", 0),
                "body_sha256": base_res.get("body_sha256", ""),
                "elapsed_ms": int(base_ms),
            }
            timing_baseline: list[float] = [base_ms] if "timing" in checks else []
            if "timing" in checks:
                while len(timing_baseline) < samples and time.perf_counter() < deadline:
                    r, ms = await self._send_raw(
                        client,
                        model["method"],
                        baseline_url,
                        baseline_headers,
                        baseline_content,
                        timeout,
                    )
                    requests_sent += 1
                    if r.get("ok"):
                        timing_baseline.append(ms)
            base_med = median(timing_baseline)

            for name, location in selected:
                if time.perf_counter() >= deadline:
                    timed_out = True
                    break
                item: dict[str, Any] = {"param": name, "location": location, "checks": {}}
                tested.append(item)
                errors: list[dict[str, Any]] = []
                sstis: list[dict[str, Any]] = []
                bools: list[dict[str, Any]] = []
                times: list[dict[str, Any]] = []
                oasts: list[dict[str, Any]] = []

                if "error" in checks:
                    for payload in _ERROR_PAYLOADS:
                        if time.perf_counter() >= deadline:
                            timed_out = True
                            break
                        res, _ = await self._send(client, model, name, location, payload, timeout)
                        requests_sent += 1
                        if res.get("ok"):
                            hits = self._error_hits(baseline_text, str(res.get("text") or ""))
                            if hits:
                                errors.append(
                                    {
                                        "payload": payload,
                                        "status_code": res.get("status_code", 0),
                                        "signatures": hits,
                                        "body_sha256": res.get("body_sha256", ""),
                                    }
                                )
                                candidates.append(
                                    {
                                        "param": name,
                                        "location": location,
                                        "check": "error",
                                        "confidence": "medium",
                                        "payload": payload,
                                        "evidence": {
                                            "signatures": hits,
                                            "status_code": res.get("status_code", 0),
                                        },
                                    }
                                )
                                break
                    item["checks"]["error"] = {
                        "tested": len(_ERROR_PAYLOADS),
                        "hit": bool(errors),
                        "hits": errors,
                    }

                if "ssti" in checks:
                    for engine, payload in _SSTI_PAYLOADS:
                        if time.perf_counter() >= deadline:
                            timed_out = True
                            break
                        res, _ = await self._send(client, model, name, location, payload, timeout)
                        requests_sent += 1
                        text = str(res.get("text") or "")
                        if (
                            res.get("ok")
                            and _SSTI_PRODUCT in text
                            and _SSTI_PRODUCT not in baseline_text
                        ):
                            hit = {
                                "engine": engine,
                                "payload": payload,
                                "expected_product": _SSTI_PRODUCT,
                                "status_code": res.get("status_code", 0),
                                "body_sha256": res.get("body_sha256", ""),
                                "snippet": self.redact_text(
                                    text[
                                        max(0, text.find(_SSTI_PRODUCT) - 80) : text.find(
                                            _SSTI_PRODUCT
                                        )
                                        + 80
                                    ]
                                )[:240],
                            }
                            sstis.append(hit)
                            candidates.append(
                                {
                                    "param": name,
                                    "location": location,
                                    "check": "ssti",
                                    "confidence": "high",
                                    "engine": engine,
                                    "payload": payload,
                                    "evidence": hit,
                                }
                            )
                    item["checks"]["ssti"] = {
                        "tested": len(_SSTI_PAYLOADS),
                        "hit": bool(sstis),
                        "hits": sstis,
                    }

                if "boolean" in checks or "timing" in checks or ("oast" in checks and callback_url):
                    pass
                if "boolean" in checks:
                    for engine, p_true, p_false in _BOOL_PAIRS:
                        if time.perf_counter() >= deadline:
                            timed_out = True
                            break
                        rt, _ = await self._send(client, model, name, location, p_true, timeout)
                        rf, _ = await self._send(client, model, name, location, p_false, timeout)
                        requests_sent += 2
                        if not (rt.get("ok") and rf.get("ok")):
                            continue
                        lt, lf = int(rt.get("length") or 0), int(rf.get("length") or 0)
                        same_status = int(rt.get("status_code") or 0) == int(
                            rf.get("status_code") or 0
                        )
                        diff = abs(lt - lf)
                        threshold = max(20, int(max(lt, lf) * 0.02))
                        if (
                            same_status
                            and rt.get("body_sha256") != rf.get("body_sha256")
                            and diff >= threshold
                        ):
                            hit = {
                                "engine": engine,
                                "true_payload": p_true,
                                "false_payload": p_false,
                                "true_status": rt.get("status_code", 0),
                                "false_status": rf.get("status_code", 0),
                                "true_length": lt,
                                "false_length": lf,
                                "length_delta": diff,
                                "baseline_length": base_summary["length"],
                            }
                            bools.append(hit)
                            candidates.append(
                                {
                                    "param": name,
                                    "location": location,
                                    "check": "boolean",
                                    "confidence": "low",
                                    "engine": engine,
                                    "evidence": hit,
                                }
                            )
                    item["checks"]["boolean"] = {
                        "pairs_tested": len(_BOOL_PAIRS),
                        "hit": bool(bools),
                        "hits": bools,
                    }

                if "timing" in checks and timing_baseline:
                    for engine in engines:
                        per: list[float] = []
                        template = _TIME_PAYLOADS[engine]
                        payload = template.format(
                            d=int(delay) if float(delay).is_integer() else delay
                        )
                        ok_all = True
                        for _ in range(samples):
                            if time.perf_counter() >= deadline:
                                timed_out = True
                                ok_all = False
                                break
                            res, ms = await self._send(
                                client, model, name, location, payload, timeout
                            )
                            requests_sent += 1
                            if not res.get("ok"):
                                ok_all = False
                                break
                            per.append(ms)
                        if not ok_all or len(per) < samples:
                            continue
                        min_ms = min(per)
                        delta_ms = min_ms - base_med
                        need = delay * 1000.0 * 0.5
                        consistent = all(x - base_med >= delay * 1000.0 * 0.35 for x in per)
                        if delta_ms >= need and consistent:
                            hit = {
                                "engine": engine,
                                "payload": payload,
                                "baseline_samples_ms": [round(x, 1) for x in timing_baseline],
                                "baseline_median_ms": round(base_med, 1),
                                "payload_samples_ms": [round(x, 1) for x in per],
                                "payload_min_ms": round(min_ms, 1),
                                "payload_median_ms": round(median(per), 1),
                                "delta_min_vs_baseline_median_ms": round(delta_ms, 1),
                                "samples": samples,
                                "delay_seconds": delay,
                            }
                            times.append(hit)
                            candidates.append(
                                {
                                    "param": name,
                                    "location": location,
                                    "check": "timing",
                                    "confidence": "medium",
                                    "engine": engine,
                                    "payload": payload,
                                    "evidence": hit,
                                }
                            )
                    item["checks"]["timing"] = {
                        "engines": engines,
                        "samples": samples,
                        "baseline_median_ms": round(base_med, 1),
                        "hit": bool(times),
                        "hits": times,
                    }

                if "oast" in checks and callback_url:
                    for payload in (callback_url, f"'||'{callback_url}'||'"):
                        if time.perf_counter() >= deadline:
                            timed_out = True
                            break
                        res, _ = await self._send(client, model, name, location, payload, timeout)
                        requests_sent += 1
                        oasts.append(
                            {
                                "payload": callback_url,
                                "status_code": res.get("status_code", 0),
                                "ok": bool(res.get("ok")),
                            }
                        )
                    item["checks"]["oast"] = {
                        "injected": len(oasts),
                        "callback_url_host": urlsplit(callback_url).netloc,
                        "hits": [],
                    }

        oast_hits: list[dict[str, Any]] = []
        if "oast" in checks and callback_url and oast_info.get("session_id"):
            try:
                from logspecter.platform.tools_ext.oast_observer import get_manager

                poll = get_manager().poll_interactions(
                    session_id=str(oast_info.get("session_id") or ""),
                    since_seq=0,
                    wait_seconds=clamp_float(args.get("oast_poll_wait"), 3.0, 0.0, 15.0),
                    ctx=ctx,
                )
                token = str(oast_info.get("correlation_token") or "")
                for inter in poll.get("interactions") or []:
                    blob = json.dumps(inter, ensure_ascii=False)
                    if token and token in blob:
                        oast_hits.append(
                            {
                                "correlation": "token",
                                "protocol": inter.get("protocol", ""),
                                "request_summary": self.redact_text(
                                    str(inter.get("request_summary") or "")
                                )[:240],
                                "source_ip": inter.get("source_ip", ""),
                            }
                        )
                if oast_hits:
                    candidates.append(
                        {
                            "param": "*",
                            "location": "oast",
                            "check": "oast",
                            "confidence": "high",
                            "evidence": {
                                "interactions": oast_hits,
                                "correlation_token": token[:4] + "…",
                            },
                        }
                    )
            except Exception as exc:
                oast_info["poll_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"

        for cand in candidates:
            record_weak_signal(
                ctx,
                tool=self.name,
                signal_type=f"injection_{cand['check']}_candidate",
                location=str(args.get("url") or ""),
                summary=f"{cand['param']} -> {cand['check']} candidate ({cand.get('confidence')})",
                evidence={
                    "param": cand["param"],
                    "location": cand.get("location", ""),
                    "check": cand["check"],
                    "confidence": cand.get("confidence", ""),
                    "engine": cand.get("engine", ""),
                    "evidence": cand.get("evidence", {}),
                },
            )
        return {
            "status": "success",
            "tool": self.name,
            "url": str(args.get("url") or ""),
            "method": model["method"],
            "baseline": base_summary,
            "params_tested": tested,
            "candidates": candidates,
            "candidate_count": len(candidates),
            "findings_count": sum(
                1 for c in candidates if c.get("check") == "ssti" or c.get("check") == "oast"
            ),
            "counts_by_check": {
                k: sum(1 for c in candidates if c["check"] == k)
                for k in ("error", "ssti", "boolean", "timing", "oast")
            },
            "requests_sent": requests_sent,
            "timed_out_early": timed_out,
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
            "oast": {**oast_info, "hits": oast_hits},
            "limits": {
                "max_params": len(selected),
                "delay_seconds": delay,
                "timing_samples": samples,
                "wall_timeout": wall,
            },
            "next_tool_hints": [
                {
                    "tool": "update_hypothesis" if candidates else "record_weak_signal",
                    "reason": "把命中的差分证据追加到对应假设；SSTI 求值/回调需再用 http_replay 单点复核后交独立 Critic。",
                },
            ],
        }

    async def _send_raw(
        self,
        client: Any,
        method: str,
        url: str,
        headers: dict[str, str],
        content: bytes | None,
        timeout: float,
    ) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        res = await http_exchange(
            client,
            method,
            url,
            headers=headers,
            content=content,
            timeout=timeout,
            max_bytes=196_608,
        )
        return res, (time.perf_counter() - t0) * 1000.0

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        if not valid_http_url(url):
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "url 必须是合法 http(s) 地址",
            }
        method = str(args.get("method") or "GET").strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH"}:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"不支持的方法: {method}",
            }
        return asyncio.run(self._probe(args, ctx))
