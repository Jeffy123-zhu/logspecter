"""è„±æ•ä¸ŽæŒ‡çº¹ã€‚

æ‰«æå™¨æœ¬èº«ä¸èƒ½å˜æˆæ–°çš„æ³„éœ²æºï¼šç»ˆç«¯è¾“å‡ºã€JSON/CSV æŠ¥å‘Šé»˜è®¤åªå†™æŽ©ç å€¼ï¼Œ
çœŸå€¼ä»…åœ¨ ``--show-secrets`` æ—¶å‘ˆçŽ°ã€‚æŒ‡çº¹ç”¨äºŽè·¨åˆ†å—åŽ»é‡ä¸Ž baseline æŠ‘åˆ¶ï¼Œ
ä½¿ç”¨ SHA-256 å‰ 16 ä¸ªåå…­è¿›åˆ¶å­—ç¬¦ï¼ˆ64 bitï¼‰ï¼Œç¢°æ’žæ¦‚çŽ‡å¯¹æœ¬åœºæ™¯è¶³å¤Ÿã€‚
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

__all__ = [
    "fingerprint",
    "mask",
    "mask_line",
    "redact_file",
    "redact_source",
    "redact_stream",
]

_FINGERPRINT_LEN = 16


def fingerprint(rule_id: str, secret: str) -> str:
    """åŒä¸€æ¡è§„åˆ™ + åŒä¸€ä¸ªå¯†é’¥å€¼ â†’ åŒä¸€æŒ‡çº¹ï¼Œä¸Žå‡ºçŽ°ä½ç½®æ— å…³ã€‚"""
    digest = hashlib.sha256(f"{rule_id}\x00{secret}".encode("utf-8", "surrogatepass")).hexdigest()
    return digest[:_FINGERPRINT_LEN]


#: æŽ©ç ä¸­é—´æ®µæœ€å¤šæ¸²æŸ“å¤šå°‘ä¸ª ``*``ã€‚çœŸå®žé•¿åº¦ç”± ``(len=N)`` ç»™å‡ºï¼Œå› æ­¤ä¸å¿…ç­‰é•¿å¡«å……
#: â€”â€” 108 å­—ç¬¦çš„å¯†é’¥è‹¥é€å­—ç¬¦æ‰“æ˜Ÿå·ï¼Œä¼šåœ¨ç»ˆç«¯é‡Œæ’‘å‡ºå››äº”è¡Œã€‚
_MAX_STARS = 8


def mask(secret: str, keep: int = 4) -> str:
    """ä¿ç•™é¦–å°¾è‹¥å¹²å­—ç¬¦ï¼Œä¸­é—´ä»¥ ``*`` å¡«å……å¹¶æ³¨æ˜ŽçœŸå®žé•¿åº¦ã€‚

    >>> mask("AKIAIOSFODNN7EXAMPLE")
    'AKIA********MPLE (len=20)'
    >>> mask("short")
    '***** (len=5)'
    """
    if not secret:
        return "<empty>"
    if len(secret) <= keep * 2 + 2:
        return "*" * len(secret) + f" (len={len(secret)})"
    head, tail = secret[:keep], secret[-keep:]
    stars = min(len(secret) - keep * 2, _MAX_STARS)
    return f"{head}{'*' * stars}{tail} (len={len(secret)})"


def mask_line(line: str, secret: str, keep: int = 4) -> str:
    """æŠŠè¡Œæ–‡æœ¬é‡Œå‡ºçŽ°çš„å¯†é’¥æ›¿æ¢ä¸ºæŽ©ç ï¼Œç”¨äºŽå±•ç¤ºå¸¦ä¸Šä¸‹æ–‡çš„è¯æ®ç‰‡æ®µã€‚"""
    if not secret or secret not in line:
        return line
    masked = mask(secret, keep).split(" (len=")[0]
    return line.replace(secret, masked)


def _json_safe_replacement(secret: str, keep: int = 4) -> str:
    """在 ``mask()`` 的基础上保证替换后 JSON 结构不被破坏。

    保留 ``mask()`` 的既有格式（含 `` (len=N)``），因为那是 ``redact`` 命令和测试依赖的
    输出契约。唯一要修的是：被匹配到的片段经常连 JSON 的收尾引号一起被吃掉
    （``sk_live_...UvW"``），脱敏后必须把引号原样还回去，否则引号配平被破坏、整行
    JSON 无法解析 —— 历史 bug：``asset_discover`` 解析 httpx JSONL 时，含密钥的那一行
    被静默丢弃，计数少一条。
    """
    stripped = secret.rstrip('"')
    trailing = secret[len(stripped) :]
    body = mask(stripped, keep=keep) if stripped else "*"
    return body + trailing


def _build_replacement_pairs(
    secrets: Iterable[str],
    *,
    keep: int = 4,
) -> list[tuple[bytes, bytes]]:
    """æž„é€ æŒ‰é•¿åº¦é™åºæŽ’åˆ—çš„ ``(å¾…æ›¿æ¢å­—èŠ‚ä¸², æŽ©ç å­—èŠ‚ä¸²)`` åˆ—è¡¨ã€‚

    åŒæ—¶åŒ…å«åŽŸå§‹å¯†é’¥ä¸Žå…¶ JSON è½¬ä¹‰å½¢å¼ï¼ˆ``json.dumps(secret)[1:-1]``ï¼‰ï¼Œç¡®ä¿ JSON è¡Œ
    åœ¨è„±æ•åŽä¾ç„¶æ˜¯åˆæ³• JSONï¼›é•¿å¯†é’¥ä¼˜å…ˆï¼Œé¿å…åŒ…å«çŸ­å¯†é’¥å­ä¸²æ—¶è¢«æˆªæ–­æ›¿æ¢ã€‚
    """
    unique_secrets = sorted({s for s in secrets if s}, key=lambda s: (-len(s), s))
    pairs: list[tuple[bytes, bytes]] = []
    seen_needles: set[bytes] = set()

    for secret in unique_secrets:
        masked = _json_safe_replacement(secret, keep=keep)
        masked_bytes = masked.encode("utf-8", "surrogatepass")
        escaped_masked_bytes = json.dumps(masked, ensure_ascii=False)[1:-1].encode(
            "utf-8", "surrogatepass"
        )

        for ensure_ascii in (False, True):
            escaped = json.dumps(secret, ensure_ascii=ensure_ascii)[1:-1]
            if escaped != secret:
                needle = escaped.encode("utf-8", "surrogatepass")
                if needle and needle not in seen_needles:
                    seen_needles.add(needle)
                    pairs.append((needle, escaped_masked_bytes))

        raw_needle = secret.encode("utf-8", "surrogatepass")
        if raw_needle and raw_needle not in seen_needles:
            seen_needles.add(raw_needle)
            pairs.append((raw_needle, masked_bytes))

    pairs.sort(key=lambda item: (-len(item[0]), item[0]))
    return pairs


def redact_stream(
    src: BinaryIO,
    dst: BinaryIO,
    secrets: Iterable[str],
    *,
    keep: int = 4,
) -> int:
    """æŒ‰äºŒè¿›åˆ¶æµé€è¡Œè¯»å– ``src``ï¼Œå°†å‘½ä¸­çš„å¯†é’¥æ›¿æ¢ä¸º ``mask(secret)`` åŽå†™å…¥ ``dst``ã€‚

    æœªå‘½ä¸­å­—èŠ‚ï¼ˆå« CRLF/LF è¡Œå°¾ä¸Žéž UTF-8 å­—èŠ‚ï¼‰åŽŸæ ·ä¿ç•™ã€‚è¿”å›žæ€»æ›¿æ¢æ¬¡æ•°ã€‚
    """
    pairs = _build_replacement_pairs(secrets, keep=keep)
    if not pairs:
        for line in src:
            dst.write(line)
        return 0

    repl_map = dict(pairs)
    pattern = re.compile(b"|".join(re.escape(needle) for needle, _ in pairs))
    replacements = 0

    def _replace(match: re.Match[bytes]) -> bytes:
        return repl_map[match.group(0)]

    for line in src:
        new_line, count = pattern.subn(_replace, line)
        if count:
            replacements += count
            dst.write(new_line)
        else:
            dst.write(line)

    return replacements


def redact_file(
    source: str | os.PathLike[str],
    dest: str | os.PathLike[str],
    secrets: Iterable[str],
    *,
    keep: int = 4,
) -> int:
    """å°†å•ä¸ªæ—¥å¿—æ–‡ä»¶è„±æ•åŽå†™å…¥ç›®æ ‡è·¯å¾„ï¼Œè¿”å›žæ›¿æ¢æ¬¡æ•°ã€‚"""
    dest_path = Path(dest)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with open(source, "rb") as src_handle, open(dest_path, "wb") as dst_handle:
        return redact_stream(src_handle, dst_handle, secrets, keep=keep)


_COMPRESSED_SUFFIXES = (".gz", ".bz2", ".xz", ".lzma", ".tgz")


def redacted_output_name(source: str | os.PathLike[str]) -> str:
    """è¾“å‡ºæ–‡ä»¶åï¼šåŽ»æŽ‰åŽ‹ç¼©åŽç¼€ï¼Œ``-``ï¼ˆstdinï¼‰å‘½åä¸º ``stdin.log``ã€‚

    >>> redacted_output_name("app.log.gz")
    'app.log'
    >>> redacted_output_name("-")
    'stdin.log'
    """
    text = str(source)
    if text == "-":
        return "stdin.log"
    name = Path(text).name
    lower = name.lower()
    for suffix in _COMPRESSED_SUFFIXES:
        if lower.endswith(suffix):
            stripped = name[: -len(suffix)]
            return stripped or (name[: -len(suffix)] + ".log")
    return name


def redact_source(
    source: str | os.PathLike[str],
    dest: str | os.PathLike[str],
    secrets: Iterable[str],
    *,
    keep: int = 4,
) -> int:
    """è„±æ•ä»»æ„ `ingest` æ”¯æŒçš„è¾“å…¥æºï¼ˆæ™®é€šæ–‡ä»¶ã€gzip/bz2/xz åŽ‹ç¼©åŒ…ã€``-`` æ ‡å‡†è¾“å…¥ï¼‰ã€‚

    ä¸Ž :func:`redact_file` çš„åŒºåˆ«åªåœ¨è¾“å…¥ä¾§ï¼šåŽ‹ç¼©æµç”± ``ingest.open_binary`` é€æ˜Žè§£åŽ‹ï¼Œ
    è¾“å‡ºå§‹ç»ˆæ˜¯è§£åŽ‹åŽçš„æ˜Žæ–‡ã€‚è¿”å›žæ›¿æ¢æ¬¡æ•°ã€‚
    """
    from logspecter.ingest import STDIN_SENTINEL, open_binary

    dest_path = Path(dest)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open_binary(source)
    try:
        with open(dest_path, "wb") as dst_handle:
            count = redact_stream(handle, dst_handle, secrets, keep=keep)
    finally:
        # stdin çš„ buffer ç”± ingest._NonClosing ä¿æŠ¤ï¼Œè¿™é‡Œ close åªå…³é—­åŒ…è£…å±‚
        if str(source) != STDIN_SENTINEL:
            handle.close()
    return count
