"""Finding retest / regression closure: replay recorded probes and classify STILL_VULNERABLE / FIXED / REGRESSED."""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar

from logspecter.platform.policy import host_in_scope, policy_for_engagement_id, url_block_reason
from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    clamp_int,
    header_names,
    record_weak_signal,
    redact_headers_for_output,
    utc_now,
    valid_http_url,
)
from logspecter.platform.tools_ext.http_replay import load_httpx

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)
_STATUS_RE = re.compile(r'"status_code"\s*:\s*(\d{3})')
_HASH_RE = re.compile(r'"body_sha256"\s*:\s*"([0-9a-f]{8,64})"')
_BODY_RE = re.compile(r'"body_preview"\s*:\s*"((?:[^"\\]|\\.){0,400})')


class RetestFindingsTool(BaseTool):
    name = "retest_findings"
    category = "evidence"
    description = (
        "Retest previously reported Findings and classify each as STILL_VULNERABLE, FIXED, "
        "REGRESSED (was FALSE_POSITIVE, now matches again), STILL_FIXED, NOT_REPRODUCED or "
        "SKIPPED. Uses explicit `probes` [{finding_id,url,method,headers,body,match}] or auto-builds "
        "a probe from the finding URL + its most recent successful http_replay execution "
        "(recorded status/body_sha256 signature). Only replay specs for findings in the current "
        "engagement, checks scope/policy before any request, never echoes header values, and by "
        "default only reports (apply_feedback=true appends a retest note to user_feedback)."
    )
    description_zh = (
        "历史 Finding 复测/回归闭环：按显式 probes 或从 Finding URL + 最近一次成功的 http_replay 记录恢复请求与签名，"
        "判定 STILL_VULNERABLE / FIXED / REGRESSED / STILL_FIXED / NOT_REPRODUCED / SKIPPED；请求前校验任务归属、"
        "范围与策略，默认只输出判定，apply_feedback=true 时把复测结论追加到 finding.user_feedback。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 55
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {
                "type": "string",
                "default": "",
                "description": "Engagement/task id; defaults to current task",
            },
            "finding_ids": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Subset to retest; empty = all findings of task",
            },
            "probes": {
                "type": "array",
                "default": [],
                "description": "Explicit replay specs: [{finding_id,url?,method?,headers?,body?,expect?:{status_codes:[200],body_contains:[],body_not_contains:[],body_sha256?,min_length?,max_length?,headers_contains?}}]",
                "items": {"type": "object"},
            },
            "max_findings": {"type": "integer", "default": 20, "description": "Cap (1-50)"},
            "timeout": {
                "type": "number",
                "default": 10.0,
                "description": "Per-request timeout seconds (2-25)",
            },
            "apply_feedback": {"type": "boolean", "default": False},
        },
        "required": [],
    }

    def _http_request(
        self, method: str, url: str, headers: dict[str, str], body: str, timeout: float
    ) -> dict[str, Any]:
        httpx_mod = load_httpx()
        out: dict[str, Any] = {
            "ok": False,
            "status_code": 0,
            "headers": {},
            "text": "",
            "length": 0,
            "body_sha256": "",
            "error": "",
        }
        try:
            with httpx_mod.Client(
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
                headers={"User-Agent": "LogSpecter-Retest/1.0"},
            ) as client:
                resp = client.request(
                    method,
                    url,
                    headers=headers,
                    content=body.encode("utf-8")
                    if body and method not in {"GET", "HEAD"}
                    else None,
                )
                raw = resp.content[:196_608]
                out.update(
                    {
                        "ok": True,
                        "status_code": int(resp.status_code),
                        "headers": {str(k).lower(): str(v) for k, v in resp.headers.items()},
                        "text": raw.decode("utf-8", errors="replace"),
                        "length": len(raw),
                        "body_sha256": __import__("hashlib").sha256(raw).hexdigest()[:16],
                    }
                )
        except Exception as exc:
            out["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        return out

    @staticmethod
    def _extract_url(finding: dict[str, Any]) -> str:
        for key in ("source", "sanitized_context", "context_summary", "ai_reasoning"):
            text = str(finding.get(key) or "")
            m = _URL_RE.search(text)
            if m:
                return m.group(0).rstrip('.,);]"')
        try:
            blob = json.dumps(finding.get("evidence") or [], ensure_ascii=False)
        except (TypeError, ValueError):
            blob = ""
        m = _URL_RE.search(blob)
        return m.group(0).rstrip('.,);]"') if m else ""

    @staticmethod
    def _auto_probe(
        finding: dict[str, Any], executions: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
        url = RetestFindingsTool._extract_url(finding)
        if not url:
            return None
        chosen: dict[str, Any] | None = None
        for ex in executions:
            args = ex.get("args") if isinstance(ex.get("args"), dict) else {}
            candidates: list[dict[str, Any]] = []
            if str(args.get("url") or "").strip():
                candidates.append(args)
            for req in args.get("requests") or []:
                if isinstance(req, dict) and str(req.get("url") or "").strip():
                    merged = {**args, **req}
                    candidates.append(merged)
            if any(str(c.get("url") or "").strip() == url for c in candidates):
                chosen = ex
                break
        if chosen is None:
            return None
        args = chosen.get("args") if isinstance(chosen.get("args"), dict) else {}
        req = next(
            (
                r
                for r in (args.get("requests") or [])
                if isinstance(r, dict) and str(r.get("url") or "").strip() == url
            ),
            None,
        )
        spec = {**args, **(req or {})}
        headers = {
            str(k): str(v)
            for k, v in (spec.get("headers") or {}).items()
            if v is not None and "{{" not in str(v)
        }
        body = str(spec.get("body") or "")
        if "{{vault:" in body or "{{vault:" in url:
            return None
        preview = str(chosen.get("output_preview") or "")
        status_m = _STATUS_RE.search(preview)
        hash_m = _HASH_RE.search(preview)
        if not status_m and not hash_m:
            return None
        expect: dict[str, Any] = {}
        if status_m:
            expect["status_codes"] = [int(status_m.group(1))]
        if hash_m:
            expect["body_sha256"] = hash_m.group(1)
        return {
            "finding_id": finding["id"],
            "url": url,
            "method": str(spec.get("method") or "GET").upper(),
            "headers": headers,
            "body": body,
            "expect": expect,
            "probe_source": f"http_replay:{chosen.get('id', '')}",
        }

    @staticmethod
    def _match(resp: dict[str, Any], expect: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        details: dict[str, Any] = {}
        if not resp.get("ok"):
            return False, {"error": resp.get("error", "request failed")}
        status = int(resp.get("status_code") or 0)
        codes = expect.get("status_codes")
        status_ok = (
            status in {int(x) for x in codes}
            if isinstance(codes, list) and codes
            else (200 <= status < 300)
        )
        details["status_ok"] = status_ok
        text = str(resp.get("text") or "")
        ok = status_ok
        for key, test in (
            (
                "body_contains",
                lambda: all(str(x) in text for x in (expect.get("body_contains") or [])),
            ),
            (
                "body_not_contains",
                lambda: all(str(x) not in text for x in (expect.get("body_not_contains") or [])),
            ),
        ):
            vals = expect.get(key) or []
            if vals:
                passed = test()
                details[key] = passed
                ok = ok and passed
        if expect.get("body_sha256"):
            passed = str(resp.get("body_sha256") or "").startswith(str(expect["body_sha256"])[:16])
            details["body_sha256_ok"] = passed
            ok = ok and passed
        if expect.get("min_length") is not None:
            passed = int(resp.get("length") or 0) >= int(expect["min_length"])
            details["min_length_ok"] = passed
            ok = ok and passed
        if expect.get("max_length") is not None:
            passed = int(resp.get("length") or 0) <= int(expect["max_length"])
            details["max_length_ok"] = passed
            ok = ok and passed
        hc = expect.get("headers_contains")
        if isinstance(hc, dict) and hc:
            rh = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
            passed = all(str(hc[k]).lower() in rh.get(str(k).lower(), "").lower() for k in hc)
            details["headers_contains_ok"] = passed
            ok = ok and passed
        return bool(ok), details

    @staticmethod
    def _classify(matched: bool, previous: str) -> str:
        prev = previous.upper()
        if matched:
            return (
                "REGRESSED"
                if prev == "FALSE_POSITIVE"
                else ("STILL_VULNERABLE" if prev not in {"RECON_NOTE"} else "REPRODUCED")
            )
        if prev in {"CONFIRMED_VULN", "CONFIRMED_SECRET"}:
            return "FIXED"
        if prev == "FALSE_POSITIVE":
            return "STILL_FIXED"
        return "NOT_REPRODUCED"

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        current = str(ctx.engagement_id or "")
        task_id = str(args.get("task_id") or current).strip()
        if current and task_id and task_id != current:
            return {
                "status": "blocked_by_policy",
                "tool": self.name,
                "exit_code": 3,
                "blocked_by_policy": True,
                "reason": "retest_findings 只能复测当前 engagement 的 Findings",
            }
        if not task_id:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "task_id 必填或在任务上下文中调用",
            }
        eng = ctx.db.get_engagement(task_id)
        if eng is None:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"无效 task_id: {task_id}",
            }
        timeout = clamp_float(args.get("timeout"), 10.0, 2.0, 25.0)
        max_findings = clamp_int(args.get("max_findings"), 20, 1, 50)
        ids = [str(x).strip() for x in (args.get("finding_ids") or []) if str(x).strip()]
        findings = ctx.db.list_findings(task_id)
        if ids:
            findings = [f for f in findings if f["id"] in set(ids)]
        findings = findings[:max_findings]
        by_id = {f["id"]: f for f in findings}
        explicit: dict[str, dict[str, Any]] = {}
        for p in args.get("probes") or []:
            if isinstance(p, dict) and str(p.get("finding_id") or "").strip():
                explicit[str(p["finding_id"]).strip()] = p
        if ids and not explicit and not findings:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "指定 finding_ids 均不属于当前任务",
            }
        executions: list[dict[str, Any]] = []
        if any(fid not in explicit for fid in by_id):
            try:
                executions = ctx.db.list_tool_executions(
                    limit=200, tool_name="http_replay", status="success", task_id=task_id
                )
            except Exception:
                executions = []
        policy = policy_for_engagement_id(ctx.db, task_id)
        targets = list(eng.get("target_paths") or [])
        rows: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        for fid, finding in by_id.items():
            previous = str(finding.get("verdict") or "PENDING").upper()
            probe = explicit.get(fid) or self._auto_probe(finding, executions)
            row: dict[str, Any] = {
                "finding_id": fid,
                "rule_id": finding.get("rule_id", ""),
                "title": finding.get("rule_name", ""),
                "previous_verdict": previous,
                "status": "SKIPPED",
                "reason": "",
                "matched": False,
            }
            if probe is None:
                row["reason"] = "no_recorded_replay_signature_or_explicit_probe"
                rows.append(row)
                counts[row["status"]] = counts.get(row["status"], 0) + 1
                continue
            url = str(probe.get("url") or self._extract_url(finding)).strip()
            method = str(probe.get("method") or "GET").strip().upper()
            if not valid_http_url(url) or method not in {
                "GET",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
                "HEAD",
                "OPTIONS",
            }:
                row.update({"reason": "invalid_probe_url_or_method", "url": url, "method": method})
                rows.append(row)
                counts[row["status"]] = counts.get(row["status"], 0) + 1
                continue
            row.update(
                {
                    "url": url,
                    "method": method,
                    "probe_source": probe.get("probe_source", "explicit")
                    if "probe_source" in probe
                    else "explicit",
                }
            )
            headers = {
                str(k): str(v) for k, v in (probe.get("headers") or {}).items() if v is not None
            }
            row["header_names"] = header_names(headers)
            if any("{{" in str(v) for v in headers.values()) or "{{vault:" in url:
                row.update(
                    {
                        "reason": "vault_template_not_supported_in_retest",
                        "header_names": row["header_names"],
                    }
                )
                rows.append(row)
                counts[row["status"]] = counts.get(row["status"], 0) + 1
                continue
            block = url_block_reason(policy, task_id, url)
            if block or not host_in_scope(url, targets):
                row.update(
                    {
                        "reason": block or "target_outside_current_task_scope",
                        "outcome": "OUT_OF_SCOPE",
                    }
                )
                rows.append(row)
                counts[row["status"]] = counts.get(row["status"], 0) + 1
                continue
            expect = probe.get("expect") if isinstance(probe.get("expect"), dict) else {}
            body = str(probe.get("body") or "")
            resp = self._http_request(method, url, headers, body, timeout)
            matched, details = self._match(resp, expect)
            status = self._classify(matched, previous)
            row.update(
                {
                    "status": status,
                    "matched": matched,
                    "match_details": details,
                    "response": {
                        "ok": bool(resp.get("ok")),
                        "status_code": resp.get("status_code", 0),
                        "length": resp.get("length", 0),
                        "body_sha256": resp.get("body_sha256", ""),
                        "headers": redact_headers_for_output(self.redact_text, resp.get("headers")),
                        "snippet": self.redact_text(str(resp.get("text") or "")[:240]),
                        "error": resp.get("error", ""),
                    },
                    "expect": expect,
                }
            )
            counts[status] = counts.get(status, 0) + 1
            if status in {"STILL_VULNERABLE", "REGRESSED", "REPRODUCED"}:
                record_weak_signal(
                    ctx,
                    tool=self.name,
                    signal_type=f"retest_{status.lower()}",
                    location=url,
                    summary=f"{status}: {finding.get('rule_name', fid)}",
                    evidence={
                        "finding_id": fid,
                        "previous_verdict": previous,
                        "status": status,
                        "http_status": resp.get("status_code", 0),
                        "body_sha256": resp.get("body_sha256", ""),
                    },
                )
            if bool(args.get("apply_feedback", False)):
                note = f"[retest {utc_now()}] {status} (previous={previous}, matched={matched}, http={resp.get('status_code', 0)})"
                old = str(finding.get("user_feedback") or "")
                try:
                    ctx.db.update_finding(fid, user_feedback=(old + "\n" + note).strip()[:1000])
                    row["feedback_applied"] = True
                except Exception as exc:
                    row["feedback_applied"] = False
                    row["feedback_error"] = f"{type(exc).__name__}: {exc}"
            rows.append(row)
        return {
            "status": "success",
            "tool": self.name,
            "task_id": task_id,
            "tested": len(rows),
            "counts": counts,
            "findings_count": sum(
                counts.get(k, 0) for k in ("STILL_VULNERABLE", "REGRESSED", "REPRODUCED")
            ),
            "results": rows,
            "verdict_mutated": False,
            "next_tool_hints": [
                {
                    "tool": "update_finding_verdict",
                    "reason": "确认 FIXED/REGRESSED 后由人工或专门流程更新 verdict；本工具默认只追加复测证据。",
                },
                {
                    "tool": "report_finding",
                    "reason": "REGRESSED/STILL_VULNERABLE 若要重新确认等级，仍走假设-Critic 流程。",
                },
            ],
        }
