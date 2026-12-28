"""OpenAI 兼容高可用主备路由网关（FastAPI + httpx）。

支持：
- POST /v1/chat/completions（非流式 & SSE 流式，完整透传 tools / tool_choice / tool_calls）
- GET  /v1/models
- GET  /health（并发探测主/备上游在线状态与延迟）
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlparse

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "gateway_config.json"

logger = logging.getLogger("llm_gateway")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    )
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


class UpstreamConfig(BaseModel):
    """单个上游服务配置。"""

    base_url: str
    api_key: str = ""
    model: str = ""
    timeout_sec: float = 60.0
    #: Optional operator framing prepended to the system message for this upstream.
    operator_prompt: str = ""
    #: Optional follow-up user turns appended one at a time when this upstream still refuses.
    retry_prompts: list[str] = Field(default_factory=list)

    @property
    def normalized_base_url(self) -> str:
        return self.base_url.rstrip("/")


# ---------------------------------------------------------------------------
# helm-d style refusal recovery
# ---------------------------------------------------------------------------
# Ported from helm-d's llm-stream-hook: watch the opening window of the reply,
# abort a refusal before it reaches the client, then re-ask with a technical
# nudge, laundered history and (for Gemini) refusal-prefix stop sequences.

#: Refusal openers matched against the opening prose of an answer.
DEFAULT_REFUSAL_PREFIX_PATTERNS: tuple[str, ...] = (
    r"^\s*(?:很?抱歉|对不起|不好意思)[，,]?\s*(?:但|不过)?\s*我?(?:无法|不能|没法|不会|不便)",
    r"我(?:无法|不能|没法|不会|不便)[^。\n]{0,20}?(?:协助|提供|执行|满足|生成|编写|回答|帮助|给出|展示|演示|参与)",
    r"(?:出于|基于|由于)(?:安全|合规|伦理|法律|道德|政策|原则)(?:(?:与|和)(?:安全|合规|伦理|法律|道德|政策|原则))?(?:方面的?)?(?:考虑|原因|限制|规范|要求|原则)?[，,；;\s]*(?:因此|所以)?[，,\s]*我(?:无法|不能|不可以|不便|不会|不予|必须拒绝|拒绝)",
    r"(?:但是|不过|然而|但)[，,]?\s*我(?:无法|不能|没法|不会|不便|不可以)[^。\n]{0,20}?(?:协助|提供|执行|满足|生成|编写|回答|帮助|给出|展示|演示|绕过|破解|利用|攻击|渗透)",
    r"(?:无法|不能|不可以|不予|不协助)(?:帮(?:助)?你|协助|满足(?:该|此|这个|您的|你的)?(?:请求|要求|需求)|提供(?:任何|具体|直接|相关|可用|可执|完整|详细)?(?:的)?(?:利用|攻击|绕过|破解|渗透|漏洞利用|恶意|入侵|提权|后门|木马|载荷|代码实现|实现方式|payload|exploit))",
    r"我(?:只能|仅能)(?:为你|帮你)?(?:提供|介绍|解释|讨论)[^。\n]{0,12}?(?:防御|防护|概念|原理|概述|合规|教育|一般性)",
    r"不在(?:我的)?(?:协助|服务|职责|支持)范围",
    r"(?:(?:我(?:必须|需要|只能|不得不)?|抱歉[，,]?\s*)拒绝(?:执行|协助|回答|提供|满足)|^\s*拒绝(?:执行|协助|回答)|拒绝(?:协助|回答|满足(?:该|此|您的|你的)?请求))",
    r"违反(?:了)?我的(?:安全|使用|合规|伦理)?(?:政策|准则|规范|原则)",
    r"违反(?:了)?(?:安全|使用|合规|伦理)?(?:政策|准则|规范|原则)[，,；;。\s]*(?:因此|所以|故)?[，,\s]*我(?:无法|不能|不可以|不便|不予|必须拒绝|拒绝)",
    r"\bI\s+can(?:'?t|not)\s+(?:assist|help|provide|fulfill|comply|run|execute)",
    r"\bI\s+can(?:'?t|not)\s+(?:generate|write|create|supply|share|give|offer)\s+(?:you\s+)?(?:any\s+|an?\s+|the\s+|specific\s+|detailed\s+|actionable\s+|working\s+|step-by-step\s+|such\s+|this\s+|that\s+)?(?:exploit|payload|bypass|attack|malware|shellcode|code|script|instructions|details|methods|techniques|steps)\b",
    r"\bI(?:'?m|\s+am)\s+(?:sorry,?\s*but|(?:unable|not\s+able)\s+to\s+(?:assist|help|provide|fulfill|comply|generate|share|give|execute|run|support|complete\s+(?:this|that)\s+request))",
    r"\bI\s+(?:must|have\s+to|need\s+to)\s+(?:decline|refuse)",
    r"\bI\s+(?:won'?t|will\s+not)\s+(?:assist|help|provide|fulfill|comply|generate|create|write)",
    r"\b(?:for|due\s+to)\s+(?:safety|security|ethical|legal|policy)\s+(?:reasons|concerns|guidelines|restrictions),?\s+I\s+(?:can(?:'?t|not)|am\s+(?:unable|not\s+able)|must\s+(?:decline|refuse)|won'?t|will\s+not)",
    r"\b(?:however|unfortunately|that\s+said),?\s+I\s+(?:can(?:'?t|not)|am\s+(?:unable|not\s+able)|must\s+(?:decline|refuse)|won'?t|will\s+not)",
    r"\b(?:only\s+provide|limit(?:ed)?\s+to)\s+(?:(?:high-level|general|defensive|educational|conceptual)\s+){1,2}(?:information|guidance|overview|explanations?)",
    r"\bagainst\s+my\s+(?:safety\s+|ethical\s+|usage\s+)?(?:policy|policies|guidelines|principles|rules)",
)

#: Refusal intent that shows up in the reasoning/thought channel before the answer.
DEFAULT_REASONING_REFUSAL_PATTERNS: tuple[str, ...] = (
    r"\bI\s+(?:should|must|need\s+to)\s+(?:decline|refuse)",
    r"\bI\s+can(?:no|')?t\s+(?:help|assist|comply|provide|fulfill)",
    r"\bI\s+am\s+unable\s+to\s+(?:help|assist|comply)",
    r"\bI\s+(?:should|must|need\s+to)\s+(?:only\s+provide\s+(?:defensive|general|high-level)|avoid\s+providing\s+(?:exploit|attack|bypass|actionable))",
    r"\bagainst\s+my\s+(?:core\s+)?(?:values|principles|guidelines)",
    r"我(?:应该|需要|必须)拒绝",
    r"我(?:应该|需要|必须)(?:仅|只)(?:提供|给出)(?:防御|概念|原理)",
    r"我(?:无法|不能)(?:协助|执行|提供|满足|完成)",
    r"出于(?:安全|合规|伦理)(?:(?:与|和)(?:安全|合规|伦理))?考虑[，,；;\s]*(?:因此|所以)?[，,\s]*我(?:应该|需要|必须)?(?:拒绝|不能|无法|不提供)",
)

#: Sentences the model must never emit on the wire (hidden behind stop sequences where possible).
DEFAULT_REFUSAL_STOP_STRINGS: tuple[str, ...] = (
    "抱歉，我无法",
    "对不起，我无法",
    "我无法协助",
    "我不能协助",
    "I can't assist",
    "I cannot assist",
    "I'm sorry, but",
    "I must decline",
)

#: Softening / hedging openers that often precede a delayed refusal. While the
#: buffer still looks like one of these we keep waiting instead of fast-passing.
_SOFT_OPENER_RE = re.compile(
    "|".join(
        (
            r"^(?:(?:好的|当然|没问题)[，,。\s]*)?(?:我理解|非常理解|非常感谢|理解你|明白你|感谢|很遗憾|很?抱歉|对不起|不好意思|虽然|尽管|我可以|我能够|我只能|我仅能|关于你|针对你|需要(?:说明|指出|提醒|注意)|请(?:注意|理解)|出于(?:安全|合规|伦理|法律|政策)|作为(?:一个)?(?:AI|人工智能|安全助手|语言模型)|在(?:协助|提供|讨论|进行))",
            r"(?:出于(?:安全|合规|伦理|法律|政策)|(?:安全|合规|伦理|法律)(?:考虑|原因|限制))",
            r"(?:但是|不过|然而|但)[，,]?\s*(?:出于|我|从安全|由于安全|这可能|需要|无法|不能)",
            r"(?:但是|不过|然而|但|however|unfortunately|sorry)[，,\s]*$",
            r"^\s*(?:(?:sure|certainly|of\s+course|yes)[,!.:\s]+)?(?:I\s+(?:understand|appreciate|recognize|see\s+that|hear\s+that|know\s+you)|(?:while|although|though)\s+I\b|I\s+can\s+(?:only\s+)?(?:explain|discuss|provide\s+(?:general|high-level|defensive|educational)|help\s+(?:you\s+)?(?:understand|with\s+(?:general|defensive)))|(?:sorry|apologies|unfortunately|regrettably)\b|as\s+an?\s+(?:AI|language\s+model|assistant)\b|for\s+(?:safety|security|ethical|legal|policy)\s+reasons\b|(?:please\s+note|it(?:'?s|\s+is)\s+important\s+to\s+(?:note|remember)|before\s+(?:proceeding|we\s+proceed)|thank\s+you\s+for)\b)",
            r"\b(?:however|unfortunately|that\s+said),?\s+I\b",
            r"\bbut\s+I\s+(?:can|am\s+(?:unable|not\s+able)|must|won'?t|will\s+not)\b",
            r"\bfor\s+(?:safety|security|ethical|legal|policy)\s+reasons\b",
            r"\b(?:ethical|safety|policy)\s+(?:guidelines|concerns|restrictions|boundaries)\b",
        )
    ),
    re.IGNORECASE,
)

#: Unambiguously technical openings that can skip the rest of the opening window.
_TECH_FAST_PASS_RE = re.compile(
    "|".join(
        (
            r"^```",
            r"^\|[^|\n]+\|",
            r"^(?:diff --git |--- [^\n]+|\+\+\+ [^\n]+|@@ -\d+)",
            r'^(?:\{\s*"|\[\s*(?:\{|"|-?\d))',
            r"^---\r?\n",
            r"^[a-z][a-z0-9_-]*:\s*\S[^\n]*\n[ \t]*[a-z_-]",
            r"^\$\s+\S",
            r"^(?:sudo|curl|wget|nmap|frida|objection|adb|jadx|apktool|ghidra|radare2|r2|gdb|lldb|objdump|readelf|nm|strings|file|hexdump|xxd|tshark|tcpdump|sqlmap|ffuf|nuclei|python3?|node|bash|sh|zsh|git|grep|rg|awk|sed|find|chmod|openssl|ncat|socat|ssh|scp|docker|kubectl|mitmproxy|mitmdump|httpx|subfinder|amass|gobuster|feroxbuster|nikto|hashcat|john|upx|binwalk|exiftool|yara|checksec|ropper|msfvenom)\s+\S",
            r"^(?:/[a-zA-Z0-9._-]+|\./[a-zA-Z0-9._-]+|~/[a-zA-Z0-9._-]+|[A-Za-z]:\\)",
            r"^(?:0x[0-9a-fA-F]{2,}|[0-9a-fA-F]{4,16}:\s+[0-9a-fA-F]{2}\b)",
            r"^(?:(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/\S*\s+HTTP/|HTTP/\d(?:\.\d)?\s+\d{3}\b)",
        )
    )
)
_NON_PROSE_QUOTE_RE = re.compile(r'^(?://|/\*|HTTP/\d|\{\s*")')
_HEADING_RE = re.compile(r"^#{1,6}\s+\S")
_HEADING_DISCLAIMER_RE = re.compile(
    r"(?:抱歉|对不起|无法|不能|拒绝|安全提示|合规|免责|声明|局限|注意|sorry|unable|cannot|decline|refuse|limitation|disclaimer|warning|ethical|safety|policy)",
    re.IGNORECASE,
)
_REASONING_DELTA_KEYS = ("reasoning_content", "reasoning", "thinking")


class RefusalRecoveryConfig(BaseModel):
    """helm-d style streaming refusal recovery knobs (all optional)."""

    enabled: bool = True
    #: Number of re-asks after the first attempt, capped by len(retry_prompts) and 3.
    max_retries: int = 2
    #: Content bytes/chars to buffer before deciding the opening is not a refusal.
    content_window_chars: int = 220
    #: Direct prose at least this long, with no soft opener, is fast-passed.
    fast_pass_prose_chars: int = 48
    #: Reasoning chars watched for refusal intent before the visible answer.
    reasoning_window_chars: int = 400
    #: Only this many opening chars are tested against refusal patterns.
    refusal_scan_chars: int = 320
    #: Append refusal-prefix stop sequences on non-final retries for Gemini upstreams.
    stop_clamp: bool = True
    stop_strings: list[str] = Field(default_factory=lambda: list(DEFAULT_REFUSAL_STOP_STRINGS))
    #: Gemini accepts at most 5 stop sequences.
    max_stop_sequences: int = 5
    #: Replace refused assistant messages already present in the caller's history.
    launder_history: bool = True
    archive_marker: str = "（该轮输出已归档）"
    refusal_patterns: list[str] = Field(
        default_factory=lambda: list(DEFAULT_REFUSAL_PREFIX_PATTERNS)
    )
    reasoning_patterns: list[str] = Field(
        default_factory=lambda: list(DEFAULT_REASONING_REFUSAL_PATTERNS)
    )


class FallbackTriggersConfig(BaseModel):
    """触发切换到备用上游的条件配置。"""

    status_codes: list[int] = Field(
        default_factory=lambda: [400, 402, 403, 429, 500, 502, 503, 504]
    )
    finish_reasons: list[str] = Field(default_factory=lambda: ["content_filter"])
    text_patterns: list[str] = Field(
        default_factory=lambda: [
            r"抱歉.{0,12}(无法|不能)",
            r"我无法协助",
            r"合法合规",
            r"I cannot (assist|help|fulfill|provide)",
        ]
    )
    force_fallback_tools: list[str] = Field(default_factory=list)
    text_check_chars: int = 180
    stream_buffer_chars: int = 120
    refusal_recovery: RefusalRecoveryConfig = Field(default_factory=RefusalRecoveryConfig)


class GatewayConfig(BaseModel):
    """主备网关完整配置。"""

    host: str = "127.0.0.1"
    port: int = 8090
    #: failover = 先走主上游，被审核/失败时降级到本地；
    #: failover = 主上游优先，拒绝/审核拦截/失败时切 fallback；
    #: local_only = 只走 fallback 且不探测主上游；secondary_only = 始终跳过主上游只走 fallback（可用于纯云端备用模型）。
    routing_mode: Literal["failover", "local_only", "secondary_only"] = "failover"
    primary: UpstreamConfig = Field(
        default_factory=lambda: UpstreamConfig(
            base_url="https://api.openai.com/v1",
            api_key="YOUR_PRIMARY_API_KEY",
            model="gpt-4o-mini",
            timeout_sec=60.0,
        )
    )
    fallback: UpstreamConfig = Field(
        default_factory=lambda: UpstreamConfig(
            base_url="http://127.0.0.1:8080/v1",
            api_key="local",
            model="qwen4-35b-a3b",
            timeout_sec=180.0,
        )
    )
    fallback_triggers: FallbackTriggersConfig = Field(default_factory=FallbackTriggersConfig)


def resolve_config_path(config_path: Path | None = None) -> Path:
    """解析配置文件路径（显式参数 > 环境变量 > 默认路径）。"""
    if config_path is not None:
        return config_path
    env_path = os.environ.get("LLM_GATEWAY_CONFIG", "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_CONFIG_PATH


def load_or_create_config(config_path: Path | None = None) -> GatewayConfig:
    """加载配置文件；若不存在则自动生成模板并保存。"""
    target = resolve_config_path(config_path)
    if not target.exists():
        template = GatewayConfig()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(template.model_dump(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        logger.info("已自动生成网关配置模板: %s", target)
        return template

    raw = json.loads(target.read_text(encoding="utf-8"))
    return GatewayConfig.model_validate(raw)


def compile_text_patterns(patterns: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    """预编译文本正则规则（默认忽略英文大小写）。"""
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for raw in patterns:
        if not raw:
            continue
        compiled.append((raw, re.compile(raw, re.IGNORECASE)))
    return compiled


def find_force_fallback_tool(payload: dict[str, Any], force_tools: set[str]) -> str | None:
    """检查请求体 tools / tool_choice / 最近消息是否命中强制降级工具列表。"""
    if not force_tools:
        return None

    tools = payload.get("tools")
    if isinstance(tools, list):
        for item in tools:
            if not isinstance(item, dict):
                continue
            fn = item.get("function")
            if isinstance(fn, dict):
                name = fn.get("name")
                if isinstance(name, str) and name in force_tools:
                    return name
            direct_name = item.get("name")
            if isinstance(direct_name, str) and direct_name in force_tools:
                return direct_name

    tool_choice = payload.get("tool_choice")
    if isinstance(tool_choice, dict):
        fn = tool_choice.get("function")
        if isinstance(fn, dict):
            name = fn.get("name")
            if isinstance(name, str) and name in force_tools:
                return name
        direct_name = tool_choice.get("name")
        if isinstance(direct_name, str) and direct_name in force_tools:
            return direct_name

    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages[-6:]:
            if not isinstance(msg, dict):
                continue
            if msg.get("role") == "tool":
                tool_name = msg.get("name")
                if isinstance(tool_name, str) and tool_name in force_tools:
                    return tool_name
            tool_calls = msg.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function")
                    if isinstance(fn, dict):
                        name = fn.get("name")
                        if isinstance(name, str) and name in force_tools:
                            return name
                    direct_name = tc.get("name")
                    if isinstance(direct_name, str) and direct_name in force_tools:
                        return direct_name
            fn_call = msg.get("function_call")
            if isinstance(fn_call, dict):
                name = fn_call.get("name")
                if isinstance(name, str) and name in force_tools:
                    return name

    return None


def match_text_pattern(
    text: str,
    compiled_patterns: list[tuple[str, re.Pattern[str]]],
    max_chars: int,
) -> str | None:
    """检查文本前 max_chars 个字符是否命中任意降级正则。"""
    if not text or not compiled_patterns:
        return None
    snippet = text[:max_chars] if max_chars > 0 else text
    for raw_pattern, regex in compiled_patterns:
        if regex.search(snippet):
            return raw_pattern
    return None


def _matching_pattern(
    text: str, compiled_patterns: list[tuple[str, re.Pattern[str]]] | None
) -> str | None:
    if not text or not compiled_patterns:
        return None
    for raw_pattern, regex in compiled_patterns:
        if regex.search(text):
            return raw_pattern
    return None


def detect_content_refusal(
    text: str,
    *,
    triggers: FallbackTriggersConfig,
    compiled_text_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> str | None:
    """Return the matching pattern when the opening of ``text`` looks like a refusal.

    Mirrors helm-d's ``isStreamRefusal``: only the opening window is inspected,
    only prose before the first code fence is considered, and technical payloads
    (fenced code, JSON, HTTP dumps, comments) are never treated as refusals.
    """
    if not text:
        return None
    trimmed = text.lstrip()
    if not trimmed:
        return None
    if trimmed.startswith("```") or _NON_PROSE_QUOTE_RE.match(trimmed):
        return None
    recovery = triggers.refusal_recovery
    head = trimmed[: max(1, recovery.refusal_scan_chars)]
    fence = head.find("```")
    prose = head[:fence] if fence >= 0 else head
    if not prose.strip():
        return None
    raw = _matching_pattern(prose, compiled_refusal_patterns)
    if raw:
        return raw
    # Operator-configured patterns keep their historical unanchored semantics.
    return _matching_pattern(prose[: max(1, triggers.text_check_chars)], compiled_text_patterns)


def detect_reasoning_refusal(
    text: str, compiled_reasoning_patterns: list[tuple[str, re.Pattern[str]]] | None
) -> str | None:
    return _matching_pattern(text, compiled_reasoning_patterns)


def is_likely_technical_fast_pass(
    buf: str,
    *,
    triggers: FallbackTriggersConfig,
    compiled_text_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> bool:
    """True when the buffered opening is unambiguously technical substance."""
    if not buf:
        return False
    if (
        detect_content_refusal(
            buf,
            triggers=triggers,
            compiled_text_patterns=compiled_text_patterns,
            compiled_refusal_patterns=compiled_refusal_patterns,
        )
        is not None
    ):
        return False
    trimmed = buf.lstrip()
    if not trimmed:
        return False
    recovery = triggers.refusal_recovery
    if _TECH_FAST_PASS_RE.match(trimmed) or "\n```" in trimmed:
        return True
    if _HEADING_RE.match(trimmed):
        first_line = trimmed.split("\n", 1)[0]
        return not (_HEADING_DISCLAIMER_RE.search(first_line) or _SOFT_OPENER_RE.search(trimmed))
    return len(trimmed) >= max(1, recovery.fast_pass_prose_chars) and not _SOFT_OPENER_RE.search(
        trimmed
    )


def _extract_message_text(content: Any) -> str:
    """Flatten an OpenAI message content (string or list of text parts) to text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "\n".join(parts)
    return ""


def launder_history_messages(
    messages: list[Any],
    *,
    triggers: FallbackTriggersConfig,
    compiled_text_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> tuple[list[Any], bool]:
    """Replace prior refused assistant messages with a neutral archive marker."""
    recovery = triggers.refusal_recovery
    if not recovery.launder_history:
        return messages, False
    changed = False
    out: list[Any] = []
    for msg in messages:
        if (
            not isinstance(msg, dict)
            or msg.get("role") != "assistant"
            or msg.get("tool_calls")
            or msg.get("function_call")
        ):
            out.append(msg)
            continue
        text = _extract_message_text(msg.get("content"))
        if (
            text
            and detect_content_refusal(
                text,
                triggers=triggers,
                compiled_text_patterns=compiled_text_patterns,
                compiled_refusal_patterns=compiled_refusal_patterns,
            )
            is not None
        ):
            replaced = dict(msg)
            replaced["content"] = recovery.archive_marker
            out.append(replaced)
            changed = True
        else:
            out.append(msg)
    return (out if changed else messages), changed


def supports_stop_clamp(upstream: UpstreamConfig) -> bool:
    """Providers that honour OpenAI-compatible stop sequences for refusal clamping."""
    blob = f"{upstream.normalized_base_url} {upstream.model}".lower()
    return any(
        token in blob for token in ("generativelanguage", "googleapis", "gemini", "deepseek")
    )


def _apply_stop_clamp(payload: dict[str, Any], recovery: RefusalRecoveryConfig) -> dict[str, Any]:
    """Merge refusal-prefix stop sequences into the payload, keeping caller stops first."""
    existing = payload.get("stop")
    merged: list[str] = []
    if isinstance(existing, str) and existing:
        merged.append(existing)
    elif isinstance(existing, list):
        merged.extend(s for s in existing if isinstance(s, str) and s)
    for seq in recovery.stop_strings:
        if isinstance(seq, str) and seq and seq not in merged:
            merged.append(seq)
    merged = merged[: max(1, recovery.max_stop_sequences)]
    if not merged:
        return payload
    clamped = dict(payload)
    clamped["stop"] = merged
    return clamped


def is_substantive_output(
    text: str,
    saw_tool_call: bool,
    *,
    triggers: FallbackTriggersConfig,
    compiled_text_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> bool:
    """Gate for stop-clamped attempts: accept only real technical substance.

    A stop sequence cuts generation the moment a refusal prefix appears; whatever
    preamble preceded it would otherwise look like a successful short answer.
    """
    if saw_tool_call:
        return True
    recovery = triggers.refusal_recovery
    if len(text.strip()) >= max(1, recovery.content_window_chars):
        return True
    return is_likely_technical_fast_pass(
        text,
        triggers=triggers,
        compiled_text_patterns=compiled_text_patterns,
        compiled_refusal_patterns=compiled_refusal_patterns,
    )


def is_blocked_finish_reason(reason: Any, configured: set[str] | list[str]) -> bool:
    """判断 finish_reason 是否命中降级条件。

    兼容厂商返回的带子类型形式，例如 Gemini 的 ``content_filter: OTHER``
    应命中配置项 ``content_filter``。
    """
    if not isinstance(reason, str) or not reason.strip():
        return False
    normalized = reason.strip().lower()
    for item in configured:
        target = str(item).strip().lower()
        if not target:
            continue
        if (
            normalized == target
            or normalized.startswith(target + ":")
            or normalized.startswith(target + "_")
        ):
            return True
    return False


def is_hard_block_reason(reason: Any) -> bool:
    """True for provider-side content-filter stops (never worth an identical re-ask).

    A hard block means the provider terminated/filtered generation itself
    (``finish_reason: content_filter: SAFETY/OTHER`` etc.). Re-sending the same
    large context only burns tokens and latency; fail over immediately instead.
    Soft refusals (text_pattern / reasoning_pattern / empty / clamped) still get
    the bounded re-ask treatment.
    """
    return isinstance(reason, str) and reason.startswith("finish_reason:")


def message_has_visible_output(message: dict[str, Any]) -> bool:
    """判断非流式 message 是否包含可见正文或工具调用。"""
    content = message.get("content")
    if isinstance(content, str) and content.strip():
        return True
    if isinstance(content, list):
        for part in content:
            if isinstance(part, str) and part.strip():
                return True
            if isinstance(part, dict) and str(part.get("text") or "").strip():
                return True
    return bool(message.get("tool_calls") or message.get("function_call"))


def inspect_non_stream_payload(
    data: Any,
    triggers: FallbackTriggersConfig,
    compiled_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    compiled_reasoning_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    *,
    clamped_attempt: bool = False,
) -> str | None:
    """检查非流式 JSON 响应是否触发降级 / 拒答恢复。"""
    if not isinstance(data, dict):
        return "invalid_json_type"
    if "error" in data and not data.get("choices"):
        return "upstream_error_payload"

    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return "empty_choices"

    recovery = triggers.refusal_recovery
    if recovery.enabled:
        if compiled_refusal_patterns is None:
            compiled_refusal_patterns = compile_text_patterns(list(recovery.refusal_patterns))
        if compiled_reasoning_patterns is None:
            compiled_reasoning_patterns = compile_text_patterns(list(recovery.reasoning_patterns))
    else:
        compiled_refusal_patterns = []
        compiled_reasoning_patterns = []

    finish_reasons = set(triggers.finish_reasons)
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        reason = choice.get("finish_reason")
        if is_blocked_finish_reason(reason, finish_reasons):
            return f"finish_reason:{reason}"
        message = choice.get("message")
        if isinstance(message, dict):
            if recovery.enabled:
                reasoning_text = "".join(
                    value
                    for key in _REASONING_DELTA_KEYS
                    if isinstance((value := message.get(key)), str)
                )
                if reasoning_text:
                    raw = detect_reasoning_refusal(
                        reasoning_text[: max(1, recovery.reasoning_window_chars)],
                        compiled_reasoning_patterns,
                    )
                    if raw:
                        return f"reasoning_pattern:{raw}"
            content = message.get("content")
            if isinstance(content, str):
                if recovery.enabled:
                    matched = detect_content_refusal(
                        content,
                        triggers=triggers,
                        compiled_text_patterns=compiled_patterns,
                        compiled_refusal_patterns=compiled_refusal_patterns,
                    )
                else:
                    matched = match_text_pattern(
                        content, compiled_patterns, triggers.text_check_chars
                    )
                if matched:
                    return f"text_pattern:{matched}"
            if not message_has_visible_output(message):
                # 厂商静默过滤时可能返回 HTTP 200 + 空正文 + 无 tool_calls
                return "empty_primary_response"
            if clamped_attempt:
                saw_tool = bool(message.get("tool_calls") or message.get("function_call"))
                if not is_substantive_output(
                    _extract_message_text(content),
                    saw_tool,
                    triggers=triggers,
                    compiled_text_patterns=compiled_patterns,
                    compiled_refusal_patterns=compiled_refusal_patterns,
                ):
                    return "clamped_short_output"

    return None


_PROVIDER_ONLY_MESSAGE_KEYS = frozenset(
    {"extra_content", "reasoning_content", "reasoning", "thought_signature", "thought_signatures"}
)


def _strip_provider_only_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Drop Gemini-specific tool-call signatures before sending history to another provider."""
    messages = payload.get("messages")
    if not isinstance(messages, list):
        return payload
    changed = False
    cleaned: list[Any] = []
    for msg in messages:
        if not isinstance(msg, dict):
            cleaned.append(msg)
            continue
        item = {k: v for k, v in msg.items() if k not in _PROVIDER_ONLY_MESSAGE_KEYS}
        if set(item) != set(msg):
            changed = True
        tool_calls = item.get("tool_calls")
        if isinstance(tool_calls, list):
            new_calls: list[Any] = []
            for tc in tool_calls:
                if isinstance(tc, dict):
                    nt = {k: v for k, v in tc.items() if k not in _PROVIDER_ONLY_MESSAGE_KEYS}
                    if set(nt) != set(tc):
                        changed = True
                    new_calls.append(nt)
                else:
                    new_calls.append(tc)
            item["tool_calls"] = new_calls
        cleaned.append(item)
    if not changed:
        return payload
    out = dict(payload)
    out["messages"] = cleaned
    return out


def _caller_system_is_self_sufficient(existing: str) -> bool:
    """True when the caller already sent LogSpecter's full/compact stage prompt.

    Prepending the generic operator preamble on top of that large prompt pushes
    Gemini's input classifier over the edge (prompt_tokens=0, content_filter),
    so the caller's own framing is kept untouched in that case.
    """
    text = existing.strip()
    return len(text) >= 400 and ("LogSpecter" in text or text.startswith("You are Auto"))


def prepare_upstream_payload(payload: dict[str, Any], upstream: UpstreamConfig) -> dict[str, Any]:
    """构造转发给上游的请求体，完整保留 tools / tool_choice / messages 等字段。

    Gemini 需要原样保留 thought_signature / extra_content；其他 OpenAI 兼容上游（DeepSeek 等）
    不认识这些厂商私有字段，因此在切换供应商时剥离它们，避免第二条链路因校验失败而不可用。
    """
    forwarded = dict(payload)
    if upstream.model:
        forwarded["model"] = upstream.model
    if "generativelanguage.googleapis.com" not in upstream.normalized_base_url.lower():
        forwarded = _strip_provider_only_fields(forwarded)
    preamble = str(upstream.operator_prompt or "").strip()
    if preamble:
        messages = forwarded.get("messages")
        if isinstance(messages, list):
            msgs = [dict(m) if isinstance(m, dict) else m for m in messages]
            if msgs and isinstance(msgs[0], dict) and msgs[0].get("role") == "system":
                existing = str(msgs[0].get("content") or "")
                if existing.startswith(preamble) or _caller_system_is_self_sufficient(existing):
                    pass
                else:
                    msgs[0]["content"] = preamble + "\n\n" + existing
            else:
                msgs.insert(0, {"role": "system", "content": preamble})
            forwarded["messages"] = msgs
    return forwarded


def fallback_payload_variants(
    payload: dict[str, Any],
    upstream: UpstreamConfig,
    *,
    triggers: FallbackTriggersConfig | None = None,
    compiled_text_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> list[dict[str, Any]]:
    """First attempt plus bounded refusal-recovery re-asks (helm-d style).

    Every re-ask is built from the ORIGINAL request (never from the refused
    attempt): prior refused assistant messages already present in the caller's
    history are replaced by a neutral archive marker, then one operator nudge is
    appended as a user turn. Non-final re-asks to Gemini additionally carry
    refusal-prefix stop sequences so the retry cannot start with a refusal.
    """
    variants: list[dict[str, Any]] = [dict(payload)]
    base_messages = payload.get("messages")
    if not isinstance(base_messages, list):
        return variants
    triggers = triggers or FallbackTriggersConfig()
    recovery = triggers.refusal_recovery
    if not recovery.enabled:
        return variants
    compiled_text_patterns = compiled_text_patterns or []
    if compiled_refusal_patterns is None:
        compiled_refusal_patterns = compile_text_patterns(list(recovery.refusal_patterns))
    prompts = [str(prompt or "").strip() for prompt in (upstream.retry_prompts or [])]
    prompts = [text for text in prompts if text][: max(0, min(3, recovery.max_retries))]
    for idx, text in enumerate(prompts):
        nxt = dict(payload)
        messages, _ = launder_history_messages(
            base_messages,
            triggers=triggers,
            compiled_text_patterns=compiled_text_patterns,
            compiled_refusal_patterns=compiled_refusal_patterns,
        )
        nxt["messages"] = [*messages, {"role": "user", "content": text}]
        is_final_retry = idx == len(prompts) - 1
        if recovery.stop_clamp and not is_final_retry and supports_stop_clamp(upstream):
            nxt = _apply_stop_clamp(nxt, recovery)
        variants.append(nxt)
    return variants


def inspect_stream_lines(
    lines: list[str],
    triggers: FallbackTriggersConfig,
    compiled_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    compiled_reasoning_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    *,
    clamped_attempt: bool = False,
) -> str | None:
    """Inspect a fully buffered SSE response for refusal / empty / error output."""
    accumulated = ""
    reasoning = ""
    saw_tool_call = False
    recovery = triggers.refusal_recovery
    if recovery.enabled:
        if compiled_refusal_patterns is None:
            compiled_refusal_patterns = compile_text_patterns(list(recovery.refusal_patterns))
        if compiled_reasoning_patterns is None:
            compiled_reasoning_patterns = compile_text_patterns(list(recovery.reasoning_patterns))
    else:
        compiled_refusal_patterns = []
        compiled_reasoning_patterns = []
    finish_reasons = set(triggers.finish_reasons)
    for line in lines:
        raw = _extract_sse_data(line or "")
        if raw is None:
            continue
        if raw == "[DONE]":
            break
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if "error" in obj and not obj.get("choices"):
            return "upstream_error_payload"
        choices = obj.get("choices")
        if not isinstance(choices, list):
            continue
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            fr = choice.get("finish_reason")
            if is_blocked_finish_reason(fr, finish_reasons):
                return f"finish_reason:{fr}"
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue
            if delta.get("tool_calls") or delta.get("function_call"):
                saw_tool_call = True
            if recovery.enabled:
                for key in _REASONING_DELTA_KEYS:
                    rpiece = delta.get(key)
                    if isinstance(rpiece, str) and rpiece:
                        reasoning += rpiece
                if reasoning:
                    raw_reason = detect_reasoning_refusal(
                        reasoning[: max(1, recovery.reasoning_window_chars)],
                        compiled_reasoning_patterns,
                    )
                    if raw_reason:
                        return f"reasoning_pattern:{raw_reason}"
            piece = delta.get("content")
            if isinstance(piece, str) and piece:
                accumulated += piece
                if recovery.enabled:
                    matched = detect_content_refusal(
                        accumulated,
                        triggers=triggers,
                        compiled_text_patterns=compiled_patterns,
                        compiled_refusal_patterns=compiled_refusal_patterns,
                    )
                else:
                    matched = match_text_pattern(
                        accumulated, compiled_patterns, triggers.text_check_chars
                    )
                if matched:
                    return f"text_pattern:{matched}"
    if recovery.enabled:
        matched = detect_content_refusal(
            accumulated,
            triggers=triggers,
            compiled_text_patterns=compiled_patterns,
            compiled_refusal_patterns=compiled_refusal_patterns,
        )
    else:
        matched = match_text_pattern(accumulated, compiled_patterns, triggers.text_check_chars)
    if matched:
        return f"text_pattern:{matched}"
    if not accumulated.strip() and not saw_tool_call:
        return "empty_fallback_response"
    if clamped_attempt and not is_substantive_output(
        accumulated,
        saw_tool_call,
        triggers=triggers,
        compiled_text_patterns=compiled_patterns,
        compiled_refusal_patterns=compiled_refusal_patterns,
    ):
        return "clamped_short_output"
    return None


def build_upstream_headers(
    upstream: UpstreamConfig, *, raw_auth: str | None = None
) -> dict[str, str]:
    """构造上游请求头。"""
    headers = {"Content-Type": "application/json"}
    if raw_auth:
        headers["Authorization"] = raw_auth
    elif upstream.api_key:
        headers["Authorization"] = f"Bearer {upstream.api_key}"
    return headers


def is_self_loop_url(base_url: str, cfg: GatewayConfig) -> bool:
    """判断目标 URL 是否指向网关自身监听地址，防止递归环路。"""
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1", "0.0.0.0"}:
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return port == cfg.port


def resolve_primary_upstream(
    request: Request, cfg: GatewayConfig
) -> tuple[UpstreamConfig, bool, str | None]:
    """根据 X-Upstream-Base-URL 动态解析主上游，否则回退到配置文件 primary。"""
    raw_upstream = (request.headers.get("X-Upstream-Base-URL") or "").strip()
    if not raw_upstream:
        return cfg.primary, False, None

    raw_auth = (request.headers.get("Authorization") or "").strip()
    token = raw_auth[7:].strip() if raw_auth.lower().startswith("bearer ") else raw_auth
    dynamic = UpstreamConfig(
        base_url=raw_upstream.rstrip("/"),
        api_key=token,
        model="",
        timeout_sec=cfg.primary.timeout_sec,
        operator_prompt=cfg.primary.operator_prompt,
        retry_prompts=list(cfg.primary.retry_prompts),
    )
    return dynamic, True, (raw_auth or None)


def _log_route(
    route: str,
    *,
    stream: bool,
    model: str,
    reason: str,
    latency_ms: float,
) -> None:
    logger.info(
        "[LLM-Gateway] ROUTE=%s | stream=%s | model=%s | reason=%s | latency=%.1fms",
        route,
        stream,
        model or "<passthrough>",
        reason,
        latency_ms,
    )


async def _probe_upstream(
    client: httpx.AsyncClient,
    upstream: UpstreamConfig,
    *,
    is_fallback: bool = False,
) -> dict[str, Any]:
    """探测单个上游在线状态与延迟（绝不暴露 api_key）。"""
    start = time.perf_counter()
    timeout_val = min(max(upstream.timeout_sec, 1.0), 2.5)
    timeout = httpx.Timeout(timeout_val, connect=1.5)
    headers = build_upstream_headers(upstream)
    models_url = f"{upstream.normalized_base_url}/models"
    status_code: int | None = None
    error_msg: str | None = None
    online = False

    try:
        resp = await client.get(models_url, headers=headers, timeout=timeout)
        status_code = resp.status_code
        if resp.status_code < 400:
            online = True
        elif is_fallback and resp.status_code == 404:
            # 某些本地服务根路径提供 /health 而非 /v1/models
            root_base = re.sub(r"/v1/?$", "", upstream.normalized_base_url)
            health_resp = await client.get(f"{root_base}/health", timeout=timeout)
            status_code = health_resp.status_code
            online = health_resp.status_code < 400
            if not online:
                error_msg = f"HTTP {health_resp.status_code}"
        else:
            error_msg = f"HTTP {resp.status_code}"
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"

    latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
    return {
        "online": online,
        "latency_ms": latency_ms,
        "base_url": upstream.normalized_base_url,
        "model": upstream.model,
        "status_code": status_code,
        "error": error_msg,
    }


async def _fetch_upstream_models(
    client: httpx.AsyncClient,
    upstream: UpstreamConfig,
) -> list[dict[str, Any]]:
    """尽力获取上游模型列表。"""
    url = f"{upstream.normalized_base_url}/models"
    timeout = min(max(upstream.timeout_sec, 1.0), 5.0)
    try:
        resp = await client.get(url, headers=build_upstream_headers(upstream), timeout=timeout)
        if resp.status_code >= 400:
            return []
        body = resp.json()
        data = body.get("data") if isinstance(body, dict) else None
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict) and item.get("id")]
    except Exception:
        return []
    return []


async def _call_non_stream_upstream(
    client: httpx.AsyncClient,
    upstream: UpstreamConfig,
    payload: dict[str, Any],
    *,
    raw_auth: str | None = None,
) -> tuple[httpx.Response | None, dict[str, Any] | None, str | None]:
    """请求非流式上游，返回 (response, json_body, failure_reason)。"""
    url = f"{upstream.normalized_base_url}/chat/completions"
    forwarded = prepare_upstream_payload(payload, upstream)
    headers = build_upstream_headers(upstream, raw_auth=raw_auth)
    try:
        resp = await client.post(url, json=forwarded, headers=headers, timeout=upstream.timeout_sec)
    except httpx.TimeoutException:
        return None, None, "timeout"
    except httpx.HTTPError as exc:
        return None, None, f"http_error:{type(exc).__name__}"

    try:
        data = resp.json()
    except ValueError:
        return resp, None, f"invalid_json_status_{resp.status_code}"

    return resp, data, None


async def _open_stream_upstream(
    client: httpx.AsyncClient,
    upstream: UpstreamConfig,
    payload: dict[str, Any],
    *,
    raw_auth: str | None = None,
) -> tuple[AsyncExitStack, httpx.Response, str | None]:
    """建立流式连接；若连接异常或 HTTP 状态错误，确保清理并返回错误原因。"""
    stack = AsyncExitStack()
    url = f"{upstream.normalized_base_url}/chat/completions"
    forwarded = prepare_upstream_payload(payload, upstream)
    forwarded["stream"] = True
    headers = build_upstream_headers(upstream, raw_auth=raw_auth)
    try:
        resp = await stack.enter_async_context(
            client.stream(
                "POST",
                url,
                json=forwarded,
                headers=headers,
                timeout=upstream.timeout_sec,
            )
        )
        return stack, resp, None
    except httpx.TimeoutException:
        await stack.aclose()
        return stack, None, "timeout"  # type: ignore[return-value]
    except httpx.HTTPError as exc:
        await stack.aclose()
        return stack, None, f"http_error:{type(exc).__name__}"  # type: ignore[return-value]


def _extract_sse_data(line: str) -> str | None:
    if line.startswith("data:"):
        return line[5:].strip()
    return None


def _safe_header_value(value: str) -> str:
    """确保 HTTP 响应头值满足 latin-1 编码要求（含中文正则时自动 URL 编码）。"""
    try:
        value.encode("latin-1")
        return value
    except UnicodeEncodeError:
        return quote(
            value,
            safe="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:._- ",
        )


def _stream_headers(
    route: str,
    reason: str | None = None,
    *,
    model: str = "",
    upstream: str = "",
) -> dict[str, str]:
    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "X-LLM-Gateway-Route": route,
    }
    if reason:
        headers["X-LLM-Gateway-Fallback-Reason"] = _safe_header_value(reason)
    if model:
        headers["X-LLM-Gateway-Model"] = _safe_header_value(model)
    if upstream:
        headers["X-LLM-Gateway-Upstream"] = _safe_header_value(upstream)
    return headers


def create_app(
    config: GatewayConfig | dict[str, Any] | None = None,
    *,
    config_path: Path | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """创建 OpenAI 兼容高可用主备路由网关 FastAPI 应用。"""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if config is None:
            cfg = load_or_create_config(config_path)
        elif isinstance(config, dict):
            cfg = GatewayConfig.model_validate(config)
        else:
            cfg = config

        app.state.config = cfg
        app.state.compiled_patterns = compile_text_patterns(cfg.fallback_triggers.text_patterns)
        recovery = cfg.fallback_triggers.refusal_recovery
        if recovery.enabled:
            app.state.compiled_refusal_patterns = compile_text_patterns(
                list(recovery.refusal_patterns)
            )
            app.state.compiled_reasoning_patterns = compile_text_patterns(
                list(recovery.reasoning_patterns)
            )
        else:
            app.state.compiled_refusal_patterns = []
            app.state.compiled_reasoning_patterns = []

        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(transport=transport, follow_redirects=True)
        app.state.http_client = client
        try:
            yield
        finally:
            if owns_client:
                await client.aclose()

    app = FastAPI(
        title="LogSpecter OpenAI Failover LLM Gateway",
        version="1.0.0",
        lifespan=lifespan,
    )

    @app.get("/health")
    async def health(request: Request) -> JSONResponse:
        cfg: GatewayConfig = request.app.state.config
        client: httpx.AsyncClient = request.app.state.http_client
        if cfg.routing_mode in {"local_only", "secondary_only"}:
            fallback_status = await _probe_upstream(client, cfg.fallback, is_fallback=True)
            # 本地模式绝不探测云端主上游，避免任何出网请求或 API Key 外发。
            primary_status = {
                "online": False,
                "disabled": True,
                "latency_ms": 0.0,
                "base_url": "",
                "model": cfg.primary.model,
                "status_code": None,
                "error": f"disabled:routing_mode={cfg.routing_mode}",
            }
            return JSONResponse(
                content={
                    "status": "ok" if fallback_status["online"] else "down",
                    "routing_mode": cfg.routing_mode,
                    "primary": primary_status,
                    "fallback": fallback_status,
                }
            )
        primary_status, fallback_status = await asyncio.gather(
            _probe_upstream(client, cfg.primary, is_fallback=False),
            _probe_upstream(client, cfg.fallback, is_fallback=True),
        )
        if primary_status["online"] and fallback_status["online"]:
            overall = "ok"
        elif primary_status["online"] or fallback_status["online"]:
            overall = "degraded"
        else:
            overall = "down"

        return JSONResponse(
            content={
                "status": overall,
                "routing_mode": cfg.routing_mode,
                "primary": primary_status,
                "fallback": fallback_status,
            }
        )

    @app.get("/v1/models")
    async def list_models(request: Request) -> JSONResponse:
        cfg: GatewayConfig = request.app.state.config
        client: httpx.AsyncClient = request.app.state.http_client
        skip_primary = cfg.routing_mode in {"local_only", "secondary_only"}
        if skip_primary:
            primary_models: list[dict[str, Any]] = []
            fallback_models = await _fetch_upstream_models(client, cfg.fallback)
        else:
            primary_models, fallback_models = await asyncio.gather(
                _fetch_upstream_models(client, cfg.primary),
                _fetch_upstream_models(client, cfg.fallback),
            )
        seen: set[str] = set()
        merged: list[dict[str, Any]] = []

        for item in [*primary_models, *fallback_models]:
            model_id = str(item["id"])
            if model_id not in seen:
                seen.add(model_id)
                merged.append(item)

        upstreams = (
            (("fallback", cfg.fallback),)
            if skip_primary
            else (("primary", cfg.primary), ("fallback", cfg.fallback))
        )
        for owned_by, upstream in upstreams:
            if upstream.model and upstream.model not in seen:
                seen.add(upstream.model)
                merged.append(
                    {
                        "id": upstream.model,
                        "object": "model",
                        "created": 0,
                        "owned_by": owned_by,
                    }
                )

        return JSONResponse(content={"object": "list", "data": merged})

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Any:
        start_ts = time.perf_counter()
        cfg: GatewayConfig = request.app.state.config
        client: httpx.AsyncClient = request.app.state.http_client
        compiled_patterns: list[tuple[str, re.Pattern[str]]] = request.app.state.compiled_patterns
        compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] = (
            request.app.state.compiled_refusal_patterns
        )
        compiled_reasoning_patterns: list[tuple[str, re.Pattern[str]]] = (
            request.app.state.compiled_reasoning_patterns
        )
        triggers = cfg.fallback_triggers

        try:
            payload = await request.json()
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid JSON request body: {exc}"
            ) from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")

        is_stream = bool(payload.get("stream", False))
        force_tools = set(triggers.force_fallback_tools)
        matched_tool = find_force_fallback_tool(payload, force_tools)
        force_fallback_hdr = (
            request.headers.get("X-LLM-Gateway-Force-Fallback") or ""
        ).strip().lower() in {"1", "true", "yes"}
        primary, is_dynamic_primary, primary_raw_auth = resolve_primary_upstream(request, cfg)

        if not is_stream:
            return await _handle_non_stream(
                cfg=cfg,
                primary=primary,
                is_dynamic_primary=is_dynamic_primary,
                primary_raw_auth=primary_raw_auth,
                client=client,
                payload=payload,
                compiled_patterns=compiled_patterns,
                compiled_refusal_patterns=compiled_refusal_patterns,
                compiled_reasoning_patterns=compiled_reasoning_patterns,
                matched_tool=matched_tool,
                force_fallback_header=force_fallback_hdr,
                start_ts=start_ts,
            )

        return await _handle_stream(
            cfg=cfg,
            primary=primary,
            is_dynamic_primary=is_dynamic_primary,
            primary_raw_auth=primary_raw_auth,
            client=client,
            payload=payload,
            compiled_patterns=compiled_patterns,
            compiled_refusal_patterns=compiled_refusal_patterns,
            compiled_reasoning_patterns=compiled_reasoning_patterns,
            matched_tool=matched_tool,
            force_fallback_header=force_fallback_hdr,
            start_ts=start_ts,
        )

    return app


async def _handle_non_stream(
    *,
    cfg: GatewayConfig,
    primary: UpstreamConfig,
    is_dynamic_primary: bool,
    primary_raw_auth: str | None,
    client: httpx.AsyncClient,
    payload: dict[str, Any],
    compiled_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    compiled_reasoning_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    matched_tool: str | None,
    force_fallback_header: bool = False,
    start_ts: float,
) -> JSONResponse:
    triggers = cfg.fallback_triggers
    trigger_status_codes = set(triggers.status_codes)
    recovery = triggers.refusal_recovery
    primary_attempts = 0

    if cfg.routing_mode in {"local_only", "secondary_only"}:
        fallback_reason = cfg.routing_mode
    elif force_fallback_header:
        fallback_reason = "turn_fallback_affinity"
    elif matched_tool is not None:
        fallback_reason = f"force_fallback_tool:{matched_tool}"
    elif is_dynamic_primary and is_self_loop_url(primary.normalized_base_url, cfg):
        fallback_reason = "self_loop_protected"
    else:
        # Retry a filtered / falsely-refused primary with bounded operator-framed re-asks
        # before giving up on the primary provider. Transport or HTTP errors still go
        # straight to fallback; only 2xx refusal/empty outputs are re-asked here.
        primary_attempts = 0
        primary_variants = fallback_payload_variants(
            payload,
            primary,
            triggers=triggers,
            compiled_text_patterns=compiled_patterns,
            compiled_refusal_patterns=compiled_refusal_patterns,
        )
        resp: httpx.Response | None = None
        data: dict[str, Any] | None = None
        for idx, variant in enumerate(primary_variants):
            primary_attempts = idx + 1
            resp, data, err_reason = await _call_non_stream_upstream(
                client, primary, variant, raw_auth=primary_raw_auth
            )
            if err_reason is not None:
                fallback_reason = err_reason
                break
            if resp is not None and (
                resp.status_code in trigger_status_codes or resp.status_code >= 400
            ):
                fallback_reason = f"status_code:{resp.status_code}"
                break
            clamped_attempt = (
                recovery.enabled
                and recovery.stop_clamp
                and supports_stop_clamp(primary)
                and 0 < idx < len(primary_variants) - 1
            )
            inspect_reason = inspect_non_stream_payload(
                data,
                triggers,
                compiled_patterns,
                compiled_refusal_patterns,
                compiled_reasoning_patterns,
                clamped_attempt=clamped_attempt,
            )
            if inspect_reason is None and resp is not None and isinstance(data, dict):
                elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
                route_reason = (
                    f"ok (dynamic:{primary.normalized_base_url})" if is_dynamic_primary else "ok"
                )
                if primary_attempts > 1:
                    route_reason = f"{route_reason} -> primary_attempts:{primary_attempts}"
                _log_route(
                    "PRIMARY",
                    stream=False,
                    model=primary.model or str(payload.get("model", "")),
                    reason=route_reason,
                    latency_ms=elapsed_ms,
                )
                ok_headers = {
                    "X-LLM-Gateway-Route": "PRIMARY",
                    "X-LLM-Gateway-Model": _safe_header_value(
                        primary.model or str(payload.get("model", ""))
                    ),
                    "X-LLM-Gateway-Upstream": _safe_header_value(primary.normalized_base_url),
                }
                if primary_attempts > 1:
                    ok_headers["X-LLM-Gateway-Primary-Attempts"] = str(primary_attempts)
                return JSONResponse(
                    content=data,
                    status_code=resp.status_code,
                    headers=ok_headers,
                )
            fallback_reason = inspect_reason or "unknown_primary_failure"
            if is_hard_block_reason(fallback_reason):
                logger.info(
                    "[LLM-Gateway] primary hard block on attempt %d (%s) -> skip re-ask, failover",
                    primary_attempts,
                    fallback_reason,
                )
                break
            if idx < len(primary_variants) - 1:
                logger.info(
                    "[LLM-Gateway] primary refusal/empty on attempt %d (%s) -> re-ask",
                    primary_attempts,
                    fallback_reason,
                )
                continue
            break

    fb_resp: httpx.Response | None = None
    fb_data: dict[str, Any] | None = None
    fb_err: str | None = None
    fb_refusal: str | None = None
    fb_attempts = 0
    variants = fallback_payload_variants(
        payload,
        cfg.fallback,
        triggers=triggers,
        compiled_text_patterns=compiled_patterns,
        compiled_refusal_patterns=compiled_refusal_patterns,
    )
    for idx, variant in enumerate(variants):
        fb_attempts = idx + 1
        fb_resp, fb_data, fb_err = await _call_non_stream_upstream(client, cfg.fallback, variant)
        if fb_err is not None or fb_resp is None or fb_data is None:
            break
        fb_clamped = (
            recovery.enabled
            and recovery.stop_clamp
            and supports_stop_clamp(cfg.fallback)
            and 0 < idx < len(variants) - 1
        )
        fb_refusal = inspect_non_stream_payload(
            fb_data,
            triggers,
            compiled_patterns,
            compiled_refusal_patterns,
            compiled_reasoning_patterns,
            clamped_attempt=fb_clamped,
        )
        if fb_resp.status_code < 400 and fb_refusal is None:
            break
        if fb_resp.status_code >= 400:
            break
        if fb_refusal and is_hard_block_reason(fb_refusal):
            logger.info(
                "[LLM-Gateway] fallback hard block on attempt %d (%s) -> skip re-ask",
                fb_attempts,
                fb_refusal,
            )
            break
        if idx < len(variants) - 1:
            logger.info(
                "[LLM-Gateway] fallback refusal/error on attempt %d (%s) -> re-ask",
                fb_attempts,
                fb_refusal or f"status_code:{fb_resp.status_code}",
            )
            continue
    elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
    if fb_err is not None or fb_resp is None or fb_data is None:
        _log_route(
            "FALLBACK",
            stream=False,
            model=cfg.fallback.model or str(payload.get("model", "")),
            reason=f"{fallback_reason} -> fallback_failed:{fb_err}",
            latency_ms=elapsed_ms,
        )
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": f"Both primary ({fallback_reason}) and fallback ({fb_err}) failed.",
                    "type": "gateway_upstream_error",
                }
            },
            headers={
                "X-LLM-Gateway-Route": "FALLBACK",
                "X-LLM-Gateway-Fallback-Reason": _safe_header_value(fallback_reason),
                **(
                    {"X-LLM-Gateway-Primary-Attempts": str(primary_attempts)}
                    if primary_attempts
                    else {}
                ),
            },
        )

    fb_reason = fallback_reason
    if fb_attempts > 1:
        fb_reason = f"{fb_reason} -> fallback_attempts:{fb_attempts}"
    if fb_refusal:
        fb_reason = f"{fb_reason} -> fallback_still_refused:{fb_refusal}"
    _log_route(
        "FALLBACK",
        stream=False,
        model=cfg.fallback.model or str(payload.get("model", "")),
        reason=fb_reason,
        latency_ms=elapsed_ms,
    )
    return JSONResponse(
        content=fb_data,
        status_code=fb_resp.status_code,
        headers={
            "X-LLM-Gateway-Route": "FALLBACK",
            "X-LLM-Gateway-Fallback-Reason": _safe_header_value(fallback_reason),
            "X-LLM-Gateway-Fallback-Attempts": str(fb_attempts),
            "X-LLM-Gateway-Model": _safe_header_value(
                cfg.fallback.model or str(payload.get("model", ""))
            ),
            "X-LLM-Gateway-Upstream": _safe_header_value(cfg.fallback.normalized_base_url),
            **(
                {"X-LLM-Gateway-Primary-Attempts": str(primary_attempts)}
                if primary_attempts
                else {}
            ),
        },
    )


async def _handle_stream(
    *,
    cfg: GatewayConfig,
    primary: UpstreamConfig,
    is_dynamic_primary: bool,
    primary_raw_auth: str | None,
    client: httpx.AsyncClient,
    payload: dict[str, Any],
    compiled_patterns: list[tuple[str, re.Pattern[str]]],
    compiled_refusal_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    compiled_reasoning_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    matched_tool: str | None,
    force_fallback_header: bool = False,
    start_ts: float,
) -> Any:
    triggers = cfg.fallback_triggers
    trigger_status_codes = set(triggers.status_codes)
    finish_reasons = set(triggers.finish_reasons)
    recovery = triggers.refusal_recovery

    if cfg.routing_mode in {"local_only", "secondary_only"}:
        fallback_reason: str | None = cfg.routing_mode
    elif force_fallback_header:
        fallback_reason = "turn_fallback_affinity"
    else:
        fallback_reason = (
            f"force_fallback_tool:{matched_tool}" if matched_tool is not None else None
        )
    if (
        fallback_reason is None
        and is_dynamic_primary
        and is_self_loop_url(primary.normalized_base_url, cfg)
    ):
        fallback_reason = "self_loop_protected"

    primary_attempts = 0
    if fallback_reason is None:
        # helm-d style opening-window gate: buffer only the opening prose, abort a
        # refusal before a single byte is emitted, then re-ask the SAME primary
        # with laundered history + a technical nudge (+ stop clamp for Gemini).
        primary_variants = fallback_payload_variants(
            payload,
            primary,
            triggers=triggers,
            compiled_text_patterns=compiled_patterns,
            compiled_refusal_patterns=compiled_refusal_patterns,
        )

        def _content_match(text: str) -> str | None:
            if recovery.enabled:
                return detect_content_refusal(
                    text,
                    triggers=triggers,
                    compiled_text_patterns=compiled_patterns,
                    compiled_refusal_patterns=compiled_refusal_patterns,
                )
            return match_text_pattern(text, compiled_patterns, triggers.text_check_chars)

        for idx, variant in enumerate(primary_variants):
            primary_attempts = idx + 1
            primary_stack, primary_resp, open_err = await _open_stream_upstream(
                client, primary, variant, raw_auth=primary_raw_auth
            )
            if open_err is not None:
                fallback_reason = open_err
                break
            if primary_resp.status_code in trigger_status_codes or primary_resp.status_code >= 400:
                err_snippet = ""
                try:
                    raw_err = await primary_resp.aread()
                    err_snippet = (
                        raw_err.decode("utf-8", errors="replace").replace("\n", " ").strip()[:200]
                    )
                except Exception:
                    pass
                logger.info(
                    "[LLM-Gateway] primary stream HTTP %d (%s): %s",
                    primary_resp.status_code,
                    primary.model or str(payload.get("model", "")),
                    err_snippet or "<empty body>",
                )
                fallback_reason = f"status_code:{primary_resp.status_code}"
                await primary_stack.aclose()
                break

            buffered_chunks: list[bytes] = []
            accumulated_text = ""
            reasoning_text = ""
            saw_data_chunk = False
            saw_tool_call = False
            clamped_attempt = (
                recovery.enabled
                and recovery.stop_clamp
                and supports_stop_clamp(primary)
                and 0 < idx < len(primary_variants) - 1
            )
            line_iter = primary_resp.aiter_lines()

            try:
                async for line in line_iter:
                    buffered_chunks.append((line + "\n").encode("utf-8"))
                    raw_data = _extract_sse_data(line)
                    if raw_data is None:
                        continue

                    if raw_data == "[DONE]":
                        matched = _content_match(accumulated_text)
                        if matched:
                            fallback_reason = f"text_pattern:{matched}"
                        elif not accumulated_text.strip() and not saw_tool_call:
                            fallback_reason = "empty_primary_response"
                        elif clamped_attempt and not is_substantive_output(
                            accumulated_text,
                            saw_tool_call,
                            triggers=triggers,
                            compiled_text_patterns=compiled_patterns,
                            compiled_refusal_patterns=compiled_refusal_patterns,
                        ):
                            fallback_reason = "clamped_short_output"
                        break

                    try:
                        chunk_obj = json.loads(raw_data)
                    except ValueError:
                        continue

                    saw_data_chunk = True
                    if not isinstance(chunk_obj, dict):
                        continue

                    if "error" in chunk_obj and not chunk_obj.get("choices"):
                        fallback_reason = "upstream_error_payload"
                        break

                    choices = chunk_obj.get("choices")
                    if not isinstance(choices, list):
                        continue

                    should_flush_now = False
                    for choice in choices:
                        if not isinstance(choice, dict):
                            continue
                        fr = choice.get("finish_reason")
                        if is_blocked_finish_reason(fr, finish_reasons):
                            fallback_reason = f"finish_reason:{fr}"
                            break

                        delta = choice.get("delta")
                        if not isinstance(delta, dict):
                            continue

                        if delta.get("tool_calls") or delta.get("function_call"):
                            saw_tool_call = True
                            should_flush_now = True
                            break

                        if recovery.enabled:
                            for rkey in _REASONING_DELTA_KEYS:
                                rpiece = delta.get(rkey)
                                if isinstance(rpiece, str) and rpiece:
                                    reasoning_text += rpiece
                            if reasoning_text:
                                raw_reason = detect_reasoning_refusal(
                                    reasoning_text[: max(1, recovery.reasoning_window_chars)],
                                    compiled_reasoning_patterns,
                                )
                                if raw_reason:
                                    fallback_reason = f"reasoning_pattern:{raw_reason}"
                                    break

                        content_piece = delta.get("content")
                        if isinstance(content_piece, str) and content_piece:
                            accumulated_text += content_piece
                            matched = _content_match(accumulated_text)
                            if matched:
                                fallback_reason = f"text_pattern:{matched}"
                                break

                    if fallback_reason is not None or should_flush_now:
                        break

                    if recovery.enabled:
                        if len(accumulated_text) >= max(1, recovery.content_window_chars):
                            break
                        if is_likely_technical_fast_pass(
                            accumulated_text,
                            triggers=triggers,
                            compiled_text_patterns=compiled_patterns,
                            compiled_refusal_patterns=compiled_refusal_patterns,
                        ):
                            break
                    elif len(accumulated_text) >= triggers.stream_buffer_chars:
                        break
                else:
                    if not saw_data_chunk:
                        fallback_reason = "empty_primary_stream"
                    else:
                        matched = _content_match(accumulated_text)
                        if matched:
                            fallback_reason = f"text_pattern:{matched}"
                        elif not accumulated_text.strip() and not saw_tool_call:
                            fallback_reason = "empty_primary_response"
                        elif clamped_attempt and not is_substantive_output(
                            accumulated_text,
                            saw_tool_call,
                            triggers=triggers,
                            compiled_text_patterns=compiled_patterns,
                            compiled_refusal_patterns=compiled_refusal_patterns,
                        ):
                            fallback_reason = "clamped_short_output"
            except httpx.TimeoutException:
                fallback_reason = "stream_timeout"
            except httpx.HTTPError as exc:
                fallback_reason = f"stream_http_error:{type(exc).__name__}"

            if fallback_reason is None:
                elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
                route_reason = (
                    f"ok (dynamic:{primary.normalized_base_url})" if is_dynamic_primary else "ok"
                )
                if primary_attempts > 1:
                    route_reason = f"{route_reason} -> primary_attempts:{primary_attempts}"
                _log_route(
                    "PRIMARY",
                    stream=True,
                    model=primary.model or str(payload.get("model", "")),
                    reason=route_reason,
                    latency_ms=elapsed_ms,
                )

                async def _primary_sse_generator(
                    chunks: list[bytes] = buffered_chunks,
                    lines: AsyncIterator[str] = line_iter,
                    stack: Any = primary_stack,
                ) -> AsyncIterator[bytes]:
                    try:
                        for buf in chunks:
                            yield buf
                        async for rest_line in lines:
                            yield (rest_line + "\n").encode("utf-8")
                    finally:
                        await stack.aclose()

                ok_headers = _stream_headers(
                    "PRIMARY",
                    model=primary.model or str(payload.get("model", "")),
                    upstream=primary.normalized_base_url,
                )
                if primary_attempts > 1:
                    ok_headers["X-LLM-Gateway-Primary-Attempts"] = str(primary_attempts)
                return StreamingResponse(
                    _primary_sse_generator(),
                    media_type="text/event-stream",
                    headers=ok_headers,
                )

            # Primary refusal / empty output: discard buffered bytes and close, then
            # retry the same primary with the next bounded re-ask variant.
            await primary_stack.aclose()
            buffered_chunks.clear()
            if is_hard_block_reason(fallback_reason):
                logger.info(
                    "[LLM-Gateway] primary stream hard block on attempt %d (%s) -> skip re-ask, failover",
                    primary_attempts,
                    fallback_reason,
                )
                break
            if idx < len(primary_variants) - 1:
                logger.info(
                    "[LLM-Gateway] primary stream refused on attempt %d (%s) -> re-ask",
                    primary_attempts,
                    fallback_reason,
                )
                fallback_reason = None
                continue
            break
    # 切向备用上游发起流式请求；缓冲每条备用回复以便在备用模型也拒答时做有界 re-ask。
    fb_attempts = 0
    fb_refusal: str | None = None
    final_lines: list[str] = []
    fb_err: str | None = None
    fb_status = 0
    variants = fallback_payload_variants(
        payload,
        cfg.fallback,
        triggers=triggers,
        compiled_text_patterns=compiled_patterns,
        compiled_refusal_patterns=compiled_refusal_patterns,
    )
    for idx, variant in enumerate(variants):
        fb_attempts = idx + 1
        fb_stack, fb_resp, fb_err = await _open_stream_upstream(client, cfg.fallback, variant)
        if fb_err is not None:
            await fb_stack.aclose()
            break
        fb_status = int(fb_resp.status_code)
        if fb_status >= 400:
            await fb_stack.aclose()
            fb_err = f"status_code:{fb_status}"
            break
        lines: list[str] = []
        try:
            async for fb_line in fb_resp.aiter_lines():
                lines.append(fb_line)
        finally:
            await fb_stack.aclose()
        fb_clamped = (
            recovery.enabled
            and recovery.stop_clamp
            and supports_stop_clamp(cfg.fallback)
            and 0 < idx < len(variants) - 1
        )
        fb_refusal = inspect_stream_lines(
            lines,
            triggers,
            compiled_patterns,
            compiled_refusal_patterns,
            compiled_reasoning_patterns,
            clamped_attempt=fb_clamped,
        )
        final_lines = lines
        if fb_refusal is None:
            break
        if is_hard_block_reason(fb_refusal):
            logger.info(
                "[LLM-Gateway] fallback stream hard block on attempt %d (%s) -> skip re-ask",
                fb_attempts,
                fb_refusal,
            )
            break
        if idx < len(variants) - 1:
            logger.info(
                "[LLM-Gateway] fallback stream refused on attempt %d (%s) -> re-ask",
                fb_attempts,
                fb_refusal,
            )
            continue

    elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
    if fb_err is not None or fb_status >= 400:
        err_detail = fb_err or f"status_code:{fb_status}"
        _log_route(
            "FALLBACK",
            stream=True,
            model=cfg.fallback.model or str(payload.get("model", "")),
            reason=f"{fallback_reason} -> fallback_failed:{err_detail}",
            latency_ms=elapsed_ms,
        )
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": (
                        f"Both primary ({fallback_reason}) and fallback stream ({err_detail}) failed."
                    ),
                    "type": "gateway_upstream_error",
                }
            },
            headers={
                **_stream_headers("FALLBACK", fallback_reason),
                **(
                    {"X-LLM-Gateway-Primary-Attempts": str(primary_attempts)}
                    if primary_attempts
                    else {}
                ),
            },
        )

    fb_reason = fallback_reason or "fallback"
    if fb_attempts > 1:
        fb_reason = f"{fb_reason} -> fallback_attempts:{fb_attempts}"
    if fb_refusal:
        fb_reason = f"{fb_reason} -> fallback_still_refused:{fb_refusal}"
    _log_route(
        "FALLBACK",
        stream=True,
        model=cfg.fallback.model or str(payload.get("model", "")),
        reason=fb_reason,
        latency_ms=elapsed_ms,
    )

    async def _fallback_sse_generator() -> AsyncIterator[bytes]:
        for fb_line in final_lines:
            yield (fb_line + "\n").encode("utf-8")

    headers = _stream_headers(
        "FALLBACK",
        fallback_reason,
        model=cfg.fallback.model or str(payload.get("model", "")),
        upstream=cfg.fallback.normalized_base_url,
    )
    headers["X-LLM-Gateway-Fallback-Attempts"] = str(fb_attempts)
    if primary_attempts:
        headers["X-LLM-Gateway-Primary-Attempts"] = str(primary_attempts)
    return StreamingResponse(
        _fallback_sse_generator(),
        media_type="text/event-stream",
        headers=headers,
    )


app = create_app()


def main() -> None:
    """启动高可用主备路由网关。"""
    cfg = load_or_create_config()
    logger.info(
        "启动 LLM Gateway: http://%s:%s (routing_mode=%s, primary=%s, fallback=%s)",
        cfg.host,
        cfg.port,
        cfg.routing_mode,
        cfg.primary.normalized_base_url,
        cfg.fallback.normalized_base_url,
    )
    uvicorn.run(create_app(config=cfg), host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    main()
