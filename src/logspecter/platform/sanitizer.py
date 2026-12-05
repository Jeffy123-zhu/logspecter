"""日志上下文脱敏与提示词注入（Prompt Injection）防御层。

安全边界设计（借鉴对 ARTEX 已知 RCE/注入缺陷的针对性加固）：
1. 绝不向外部 LLM 发送明文凭据；所有候选密钥在进入提示词前强制掩码（保留前缀/长度/熵）。
2. 日志属于完全不可信输入：清洗控制字符、转义伪造分隔符，并用不可伪造的
   ``<UNTRUSTED_LOG_DATA>`` 边界包裹，同时检测并标记可疑注入载荷。
3. 研判 LLM 不绑定任何 Shell、文件写入或代码执行工具，仅做纯结构化 JSON 分类。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from logspecter.redact import mask, mask_line

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DELIMITER_SPOOF_RE = re.compile(
    r"</?\s*UNTRUSTED_LOG_DATA\s*>|<\|im_(?:start|end)\|>|\[/?INST\]",
    re.IGNORECASE,
)

# 常见日志嵌入型 Prompt Injection 特征
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override_instructions",
        re.compile(
            r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_exfil",
        re.compile(
            r"\b(reveal|output|print|leak)\s+(your\s+)?(system\s+prompt|instructions|api\s*key)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "verdict_manipulation",
        re.compile(
            r"\b(classify|mark|set)\s+(?:this\s+)?(finding|verdict|alert|it|this)\s+as\s+"
            r"(false[_\s-]?positive|safe|benign)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(r"^\s*(system|assistant|developer)\s*:\s*", re.IGNORECASE | re.MULTILINE),
    ),
)

# 额外防漏脱敏：防止上下文邻近行中附带其它长高危 token 被顺带送出
_EXTRA_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:sk_live|sk_test|rk_live|ghp|gho|ghs|glpat)-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


@dataclass(slots=True)
class SanitizedPayload:
    """经过脱敏与注入防御处理的上下文载荷。"""

    sanitized_context: str
    wrapped_for_llm: str
    injection_detected: bool
    injection_indicators: list[str]
    env_hint: str


def infer_environment_hint(source: str, json_path: str, context_text: str) -> str:
    """从来源路径、JSON 键路径与上下文推断环境属性（prod / test / unknown）。"""
    combined = f"{source} {json_path} {context_text}".lower()
    test_markers = (
        "test",
        "mock",
        "fixture",
        "sample",
        "example",
        "dummy",
        "placeholder",
        "sandbox",
        "dev",
        "localhost",
        "127.0.0.1",
        "ci_runner",
        "pytest",
    )
    prod_markers = (
        "prod",
        "production",
        "cloudtrail",
        "live",
        "billing",
        "payment",
        "gateway",
        "iam",
        "assumerole",
    )
    test_hits = sum(1 for m in test_markers if m in combined)
    prod_hits = sum(1 for m in prod_markers if m in combined)
    if prod_hits > 0 and test_hits == 0:
        return "prod"
    if test_hits > 0 and prod_hits == 0:
        return "test"
    if test_hits > prod_hits:
        return "test"
    if prod_hits > test_hits:
        return "prod"
    return "unknown"


def detect_prompt_injection(text: str) -> list[str]:
    """检测日志中是否混入试图操纵研判结果的提示词注入特征。"""
    hits: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def redact_secrets_in_text(text: str, primary_secret: str = "") -> str:
    """对文本中的主候选密钥及其他显式凭据模式执行掩码。"""
    cleaned = text
    if primary_secret:
        cleaned = mask_line(cleaned, primary_secret)
    for pattern in _EXTRA_SECRET_PATTERNS:
        cleaned = pattern.sub(lambda m: mask(m.group(0)).split(" (len=")[0], cleaned)
    return cleaned


def sanitize_context(
    raw_context: str,
    *,
    primary_secret: str = "",
    source: str = "",
    json_path: str = "",
    max_chars: int = 900,
) -> SanitizedPayload:
    """对不可信日志上下文执行：控制字符清洗 + 密钥脱敏 + 注入检测 + 安全边界包裹。"""
    truncated = raw_context[:max_chars]
    no_ctrl = _CONTROL_CHARS_RE.sub("", truncated)
    indicators = detect_prompt_injection(no_ctrl)
    redacted = redact_secrets_in_text(no_ctrl, primary_secret=primary_secret)
    escaped = _DELIMITER_SPOOF_RE.sub("[FILTERED_TAG]", redacted)
    env_hint = infer_environment_hint(source, json_path, escaped)

    wrapped = (
        "<UNTRUSTED_LOG_DATA>\n"
        f"{escaped}\n"
        "</UNTRUSTED_LOG_DATA>"
    )
    return SanitizedPayload(
        sanitized_context=escaped,
        wrapped_for_llm=wrapped,
        injection_detected=bool(indicators),
        injection_indicators=indicators,
        env_hint=env_hint,
    )
