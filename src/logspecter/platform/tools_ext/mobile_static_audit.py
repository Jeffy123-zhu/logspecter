"""Static mobile package audit for APK/IPA without external SDKs (zipfile + AXML/DEX/plist/Mach-O string extraction)."""

from __future__ import annotations

import contextlib
import hashlib
import math
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import clamp_int, record_weak_signal

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{6,300}")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|dev|app|co|cloud|tech|ai|info|me|xyz|top|site|shop|online|cc|tv|us|uk|de|jp|sg|hk)\b",
    re.I,
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I),
        False,
    ),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), False),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), False),
    ("stripe_secret_key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"), False),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), False),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), False),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        False,
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*[\"']([^\"'\s]{10,120})[\"']"
        ),
        True,
    ),
)
_BENIGN_DOMAIN_PREFIXES = (
    "java.",
    "javax.",
    "android.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "org.jetbrains.",
    "org.w3.",
    "org.xml.",
    "org.json.",
    "org.apache.",
    "com.google.",
    "com.android.",
    "com.apple.",
    "com.facebook.",
    "com.squareup.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
    "dalvik.",
    "libcore.",
    "sun.",
    "microsoft.",
    "system.",
    "schemas.",
    "example.com",
    "localhost",
)
_BENIGN_PATHISH = (
    ".java",
    ".class",
    ".xml",
    ".png",
    ".jpg",
    ".webp",
    ".so",
    ".dex",
    ".kt",
    ".smali",
    ".html",
    ".css",
    ".js",
    ".zip",
    ".ttf",
    ".woff",
)
_WEBVIEW_ANDROID = (
    "addJavascriptInterface",
    "@JavascriptInterface",
    "setJavaScriptEnabled",
    "JSBridge",
    "WebViewClient",
    "shouldOverrideUrlLoading",
    "onJsPrompt",
    "evaluateJavascript",
    "WebChromeClient",
    "android.webkit.WebView",
)
_WEBVIEW_IOS = (
    "WKWebView",
    "UIWebView",
    "WKScriptMessageHandler",
    "addScriptMessageHandler",
    "evaluateJavaScript",
    "JSBridge",
    "shouldStartLoadWith",
    "allowsArbitraryLoads",
)


def _shannon(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mask(value: str) -> str:
    text = str(value or "")
    if len(text) <= 8:
        return text[:2] + "***"
    return text[:4] + "…" + text[-3:] + f" (len={len(text)})"


class _Axml:
    """Minimal Android binary-XML reader: string pool + start/end elements + typed attributes."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.strings: list[str] = []

    @staticmethod
    def _len8(data: bytes, p: int) -> tuple[int, int]:
        v = data[p]
        p += 1
        if v & 0x80:
            v = ((v & 0x7F) << 8) | data[p]
            p += 1
        return v, p

    @staticmethod
    def _len16(data: bytes, p: int) -> tuple[int, int]:
        v = struct.unpack_from("<H", data, p)[0]
        p += 2
        if v & 0x8000:
            v = ((v & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
            p += 2
        return v, p

    def _read_pool(self, start: int) -> None:
        data = self.data
        header_size = struct.unpack_from("<H", data, start + 2)[0]
        count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
            "<IIIII", data, start + 8
        )
        offsets_at = start + header_size
        pool_at = start + strings_start
        strings: list[str] = []
        for i in range(min(count, 200_000)):
            off = struct.unpack_from("<I", data, offsets_at + 4 * i)[0]
            p = pool_at + off
            try:
                if flags & 0x100:
                    _, p = self._len8(data, p)
                    n, p = self._len8(data, p)
                    raw = data[p : p + n]
                    strings.append(raw.decode("utf-8", errors="replace"))
                else:
                    _, p = self._len16(data, p)
                    n = struct.unpack_from("<H", data, p)[0]
                    p += 2
                    strings.append(data[p : p + n * 2].decode("utf-16le", errors="replace"))
            except (IndexError, struct.error):
                continue
        self.strings = strings

    def _s(self, idx: int) -> str:
        if idx == 0xFFFFFFFF or idx < 0 or idx >= len(self.strings):
            return ""
        return self.strings[idx]

    def parse(self) -> dict[str, Any]:
        data = self.data
        if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
            raise ValueError("not Android binary XML")
        roots: list[dict[str, Any]] = []
        stack: list[dict[str, Any]] = []
        pos = 8
        while pos + 8 <= len(data):
            ctype, _header_size, size = struct.unpack_from("<HHI", data, pos)
            if size < 8 or pos + size > len(data):
                break
            if ctype == 0x0001:
                self._read_pool(pos)
            elif ctype == 0x0102:  # START_ELEMENT
                try:
                    name_idx = struct.unpack_from("<I", data, pos + 20)[0]
                    attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
                    attrs: dict[str, str] = {}
                    base = pos + 16 + attr_start
                    for j in range(attr_count):
                        a = base + j * attr_size
                        _ns, aname, raw = struct.unpack_from("<III", data, a)
                        vtype = data[a + 15]
                        vdata = struct.unpack_from("<I", data, a + 16)[0]
                        key = self._s(aname)
                        if raw != 0xFFFFFFFF:
                            val = self._s(raw)
                        elif vtype == 0x03:
                            val = self._s(vdata)
                        elif vtype == 0x12:
                            val = "true" if vdata else "false"
                        elif vtype in (0x10, 0x11):
                            val = str(struct.unpack("<i", struct.pack("<I", vdata))[0])
                        else:
                            val = str(vdata)
                        if key:
                            attrs[key] = val
                    node = {"tag": self._s(name_idx), "attrs": attrs, "children": []}
                    if stack:
                        stack[-1]["children"].append(node)
                    else:
                        roots.append(node)
                    stack.append(node)
                except (IndexError, struct.error):
                    pass
            elif ctype == 0x0103 and stack:  # END_ELEMENT
                stack.pop()
            pos += size
        return {"roots": roots}


def parse_android_manifest(data: bytes) -> dict[str, Any]:
    """Return normalized manifest facts from binary AXML or plain-text XML."""
    roots: list[dict[str, Any]] = []
    source = ""
    if data.lstrip().startswith(b"<"):
        et = ET.fromstring(data)

        def conv(el: ET.Element) -> dict[str, Any]:
            attrs = {(k.split("}", 1)[-1] if "}" in k else k): str(v) for k, v in el.attrib.items()}
            return {
                "tag": el.tag.split("}", 1)[-1],
                "attrs": attrs,
                "children": [conv(c) for c in list(el)],
            }

        roots = [conv(et)]
        source = "plain_xml"
    else:
        roots = _Axml(data).parse().get("roots") or []
        source = "binary_axml"
    manifest = next((r for r in roots if r.get("tag") == "manifest"), None)
    if manifest is None:
        raise ValueError("manifest root not found")
    out: dict[str, Any] = {
        "source": source,
        "package": manifest["attrs"].get("package", ""),
        "version_name": "",
        "version_code": "",
        "uses_sdk": {},
        "permissions": [],
        "exported_components": [],
        "components": [],
        "deep_links": [],
        "application_flags": {},
    }
    for child in manifest.get("children") or []:
        tag = child.get("tag")
        a = child.get("attrs") or {}
        if tag == "uses-sdk":
            out["uses_sdk"] = {
                "min_sdk": a.get("minSdkVersion", ""),
                "target_sdk": a.get("targetSdkVersion", ""),
            }
        elif tag == "uses-permission":
            name = a.get("name", "")
            if name:
                out["permissions"].append(name)
        elif tag == "application":
            out["version_name"] = a.get("versionName", "")
            out["version_code"] = a.get("versionCode", "")
            out["application_flags"] = {
                k: a.get(k)
                for k in ("debug", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig")
                if k in a
            }
            for comp in child.get("children") or []:
                ctag = comp.get("tag")
                if ctag not in {"activity", "activity-alias", "service", "receiver", "provider"}:
                    continue
                ca = comp.get("attrs") or {}
                intent_filters = [
                    x for x in (comp.get("children") or []) if x.get("tag") == "intent-filter"
                ]
                explicit = ca.get("exported")
                exported = (
                    explicit if explicit is not None else ("true" if intent_filters else "false")
                )
                record = {
                    "type": ctag,
                    "name": ca.get("name", ""),
                    "exported": exported == "true",
                    "exported_explicit": explicit is not None,
                    "permission": ca.get("permission", ""),
                    "authorities": ca.get("authorities", ""),
                    "intent_filter_count": len(intent_filters),
                }
                out["components"].append(record)
                if record["exported"]:
                    out["exported_components"].append(record)
                for itf in intent_filters:
                    for d in itf.get("children") or []:
                        if d.get("tag") == "data":
                            da = d.get("attrs") or {}
                            link = {
                                "component": ca.get("name", ""),
                                "scheme": da.get("scheme", ""),
                                "host": da.get("host", ""),
                                "path": da.get("path", ""),
                                "path_prefix": da.get("pathPrefix", ""),
                            }
                            if link["scheme"] or link["host"]:
                                out["deep_links"].append(link)
    out["permissions"] = list(dict.fromkeys(out["permissions"]))
    return out


def _dex_strings(data: bytes, limit: int = 300_000) -> list[str]:
    out: list[str] = []
    if len(data) < 112 or not data.startswith(b"dex\n"):
        return out
    try:
        count, table = struct.unpack_from("<II", data, 56)
    except struct.error:
        return out
    if count > 5_000_000 or table <= 0 or table + count * 4 > len(data):
        return out
    for i in range(min(count, limit)):
        try:
            soff = struct.unpack_from("<I", data, table + i * 4)[0]
            p = soff
            while data[p] & 0x80:  # uleb128 utf16 length
                p += 1
            p += 1
            end = data.find(b"\x00", p)
            if end < 0 or end - p > 20_000:
                continue
            s = data[p:end].decode("utf-8", errors="replace")
            if len(s) >= 3:
                out.append(s)
        except (IndexError, struct.error):
            continue
    return out


def _macho_strings(data: bytes, limit: int = 80_000) -> list[str]:
    out: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{5,}", data):
        if len(out) >= limit:
            break
        out.append(m.group(0).decode("ascii", "replace"))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", data):
        if len(out) >= limit:
            break
        out.append(m.group(0).decode("utf-16le", "replace"))
    return out


class MobileStaticAuditTool(BaseTool):
    name = "mobile_static_audit"
    category = "mobile"
    description = (
        "Static audit of an authorized APK or IPA (also accepts a directory of packages). Pure "
        "Python: APK parses binary AndroidManifest (AXML) for package/permissions/exported "
        "components/deep links and DEX string tables; IPA reads Info.plist for URL schemes/ATS and "
        "extracts strings from Mach-O binaries/frameworks. Extracts masked hard-coded secrets, "
        "URLs/API hosts, WebView/JSBridge indicators and returns API hints for auth_matrix. No "
        "dynamic execution; Frida/SSL-pinning bypass stays external."
    )
    description_zh = (
        "移动端静态审计：APK 解析二进制 AndroidManifest（包名/权限/导出组件/DeepLink/WebView 指标）与 DEX 字符串表；"
        "IPA 读取 Info.plist（URL Scheme/ATS）并扫描 Mach-O 可执行文件/框架字符串。输出脱敏硬编码密钥、URL/隐藏 API 域名、"
        "WebView/JSBridge 指标，可回流 auth_matrix 做授权接口矩阵。纯静态，不执行 App。"
    )
    binary = None
    install_hint = ""
    timeout_seconds = 90
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Absolute/workspace path to .apk/.ipa or a directory containing them",
            },
            "max_strings": {
                "type": "integer",
                "default": 120000,
                "description": "Max extracted strings per package (1000-500000)",
            },
            "max_files": {
                "type": "integer",
                "default": 3,
                "description": "When path is a directory, max packages to audit",
            },
        },
        "required": ["path"],
    }

    # ------------------------------------------------------------- extraction
    def _scan_strings(self, entries: list[tuple[str, list[str]]], *, limit: int) -> dict[str, Any]:
        secrets: list[dict[str, Any]] = []
        seen_secrets: set[str] = set()
        urls: list[str] = []
        hosts: list[str] = []
        webview: dict[str, int] = {}
        total = 0
        for where, strings in entries:
            for s in strings:
                total += 1
                if total > limit:
                    break
                if len(s) <= 4000:
                    for label, pattern, need_entropy in _SECRET_PATTERNS:
                        for m in pattern.finditer(s):
                            raw = m.group(1) if m.lastindex else m.group(0)
                            if need_entropy and _shannon(raw) < 3.2:
                                continue
                            if raw.lower() in {
                                "example",
                                "password",
                                "changeme",
                                "your_api_key",
                                "xxxxxxxx",
                            } or raw.startswith("$"):
                                continue
                            key = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]
                            if key in seen_secrets:
                                continue
                            seen_secrets.add(key)
                            secrets.append(
                                {
                                    "type": label,
                                    "value_masked": _mask(self.redact_text(raw)),
                                    "entropy": round(_shannon(raw), 2),
                                    "location": where,
                                }
                            )
                for um in _URL_RE.findall(s):
                    u = um.rstrip(".,);]\"'")
                    try:
                        parsed = urlparse(u)
                    except ValueError:
                        continue
                    if parsed.hostname and len(urls) < 200 and u not in urls:
                        urls.append(u)
                    if parsed.hostname:
                        h = parsed.hostname.lower()
                        if (
                            len(hosts) < 300
                            and h not in hosts
                            and not h.startswith(_BENIGN_DOMAIN_PREFIXES)
                            and not re.fullmatch(r"[\d.]+", h)
                        ):
                            hosts.append(h)
                if len(s) <= 3000:
                    if re.search(r"^[a-z0-9.-]+\.[a-z]{2,12}$", s, re.I) and "." in s:
                        low = s.lower()
                        if (
                            len(hosts) < 300
                            and low not in hosts
                            and not low.startswith(_BENIGN_DOMAIN_PREFIXES)
                            and not any(low.endswith(x) for x in _BENIGN_PATHISH)
                            and not re.search(r"\.(java|class|kt|smali)$", low)
                        ):
                            hosts.append(low)
                    for fm in _DOMAIN_RE.findall(s):
                        low = fm.lower().strip(".")
                        if (
                            len(hosts) < 300
                            and low not in hosts
                            and not low.startswith(_BENIGN_DOMAIN_PREFIXES)
                            and "." in low
                        ):
                            tld = low.rsplit(".", 1)[-1]
                            if (
                                tld in {"com", "net", "org", "io", "cn"}
                                and "." not in low[: -len(tld) - 1]
                            ):
                                # Single-label "foo.com" may be package noise; keep only from URL-like strings.
                                continue
                            hosts.append(low)
                    for token in _WEBVIEW_ANDROID + _WEBVIEW_IOS:
                        if token in s:
                            webview[token] = webview.get(token, 0) + 1
            if total > limit:
                break
        return {
            "secrets": secrets,
            "urls": urls[:200],
            "api_hosts": hosts[:300],
            "webview_indicators": webview,
            "strings_scanned": min(total, limit),
        }

    def _audit_apk(self, path: Path, limit: int) -> dict[str, Any]:
        warnings: list[str] = []
        manifest: dict[str, Any] = {}
        strings_entries: list[tuple[str, list[str]]] = []
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()[:5000]
            names = {i.filename for i in infos}
            if "AndroidManifest.xml" in names:
                try:
                    manifest = parse_android_manifest(zf.read("AndroidManifest.xml"))
                except Exception as exc:
                    warnings.append(
                        f"manifest_parse_failed: {type(exc).__name__}: {str(exc)[:120]}"
                    )
            else:
                warnings.append("AndroidManifest.xml missing")
            dex_count = 0
            for info in infos:
                fn = info.filename
                if re.fullmatch(r"classes\d*\.dex", fn) and info.file_size <= 120_000_000:
                    dex_count += 1
                    try:
                        strings_entries.append((fn, _dex_strings(zf.read(info), 400_000)))
                    except Exception as exc:
                        warnings.append(f"dex_read_failed:{fn}:{type(exc).__name__}")
                elif (
                    fn.startswith(("assets/", "res/raw/"))
                    and fn.endswith(
                        (".json", ".xml", ".js", ".txt", ".properties", ".config", ".yaml", ".yml")
                    )
                    and info.file_size <= 2_000_000
                ):
                    try:
                        text = zf.read(info).decode("utf-8", "replace")
                        strings_entries.append(
                            (
                                fn,
                                [line.strip() for line in text.splitlines() if line.strip()][
                                    :20_000
                                ],
                            )
                        )
                    except Exception:
                        pass
        scanned = self._scan_strings(strings_entries, limit=limit)
        return {
            "package_type": "apk",
            "file": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()
            if path.stat().st_size <= 80_000_000
            else "",
            "manifest": manifest,
            "dex_files": dex_count,
            "warnings": warnings,
            **scanned,
        }

    def _audit_ipa(self, path: Path, limit: int) -> dict[str, Any]:
        warnings: list[str] = []
        plist: dict[str, Any] = {}
        entries: list[tuple[str, list[str]]] = []
        app_prefix = ""
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()[:8000]
            info = next(
                (i for i in infos if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", i.filename)),
                None,
            )
            if info is not None:
                app_prefix = info.filename.rsplit("/", 1)[0]
                try:
                    plist = plistlib.loads(zf.read(info)) or {}
                except Exception as exc:
                    warnings.append(
                        f"Info.plist parse failed: {type(exc).__name__}: {str(exc)[:120]}"
                    )
            else:
                warnings.append("Payload/*.app/Info.plist missing")
            binaries = 0
            for inf in infos:
                if inf.file_size > 120_000_000:
                    continue
                fn = inf.filename
                is_binary = fn.startswith(app_prefix + "/") and (
                    (fn.endswith("/" + fn.rsplit("/", 1)[-1]) and "/Frameworks/" not in fn)
                    or fn.endswith(".dylib")
                    or (
                        "/Frameworks/" in fn and not fn.endswith((".plist", ".nib", ".car", ".png"))
                    )
                )
                ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
                is_plist = fn.endswith(".plist") and not fn.endswith("Info.plist")
                is_text = (
                    ext
                    in {
                        "json",
                        "xml",
                        "js",
                        "txt",
                        "strings",
                        "config",
                        "conf",
                        "env",
                        "yaml",
                        "yml",
                        "html",
                    }
                    and inf.file_size <= 3_000_000
                )
                if is_text:
                    with contextlib.suppress(Exception):
                        entries.append(
                            (
                                fn,
                                [
                                    line.strip()
                                    for line in zf.read(inf).decode("utf-8", "replace").splitlines()
                                    if line.strip()
                                ][:20_000],
                            )
                        )
                elif is_plist and inf.file_size <= 5_000_000:
                    try:
                        obj = plistlib.loads(zf.read(inf))
                        entries.append(
                            (
                                fn,
                                [f"{k} = {v}" for k, v in obj.items()]
                                if isinstance(obj, dict)
                                else [str(obj)],
                            )
                        )
                    except Exception:
                        pass
                elif is_binary:
                    try:
                        raw = zf.read(inf)
                    except Exception:
                        continue
                    if raw[:4] in {
                        b"\xcf\xfa\xed\xfe",
                        b"\xce\xfa\xed\xfe",
                        b"\xfe\xed\xfa\xcf",
                        b"\xfe\xed\xfa\xce",
                        b"\xca\xfe\xba\xbe",
                        b"\xbe\xba\xfe\xca",
                    } or fn.endswith(".dylib"):
                        binaries += 1
                        entries.append((fn, _macho_strings(raw)))
        scanned = self._scan_strings(entries, limit=limit)
        url_schemes: list[str] = []
        for item in plist.get("CFBundleURLTypes") or []:
            if isinstance(item, dict):
                url_schemes.extend(str(s) for s in (item.get("CFBundleURLSchemes") or []) if str(s))
        ats = (
            plist.get("NSAppTransportSecurity")
            if isinstance(plist.get("NSAppTransportSecurity"), dict)
            else {}
        )
        facts = {
            "bundle_id": plist.get("CFBundleIdentifier", ""),
            "bundle_name": plist.get("CFBundleName", ""),
            "version": plist.get("CFBundleShortVersionString", ""),
            "build": plist.get("CFBundleVersion", ""),
            "url_schemes": list(dict.fromkeys(url_schemes)),
            "deep_links": [{"scheme": s} for s in dict.fromkeys(url_schemes)],
            "ats": {
                k: ats[k]
                for k in (
                    "NSAllowsArbitraryLoads",
                    "NSAllowsArbitraryLoadsInWebContent",
                    "NSAllowsLocalNetworking",
                )
                if k in ats
            },
            "file_sharing": bool(plist.get("UIFileSharingEnabled", False)),
            "document_types": len(plist.get("CFBundleDocumentTypes") or []),
        }
        return {
            "package_type": "ipa",
            "file": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()
            if path.stat().st_size <= 80_000_000
            else "",
            "plist": facts,
            "macho_binaries_scanned": binaries,
            "warnings": warnings,
            **scanned,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw_path = str(args.get("path") or "").strip()
        if not raw_path:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "path 必填（APK/IPA 文件或包含它们的目录）",
            }
        target = ctx.resolve_target(raw_path)
        if not target.exists():
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"路径不存在: {raw_path}",
            }
        limit = clamp_int(args.get("max_strings"), 120000, 1000, 500000)
        max_files = clamp_int(args.get("max_files"), 3, 1, 10)
        if target.is_dir():
            files = sorted(
                [
                    p
                    for p in target.iterdir()
                    if p.is_file() and p.suffix.lower() in {".apk", ".ipa"}
                ]
            )[:max_files]
        else:
            files = [target]
        if not files:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "目录内没有 .apk/.ipa 文件",
            }
        analyses: list[dict[str, Any]] = []
        for fpath in files:
            ext = fpath.suffix.lower()
            if ext not in {".apk", ".ipa"}:
                analyses.append(
                    {"file": fpath.name, "error": "unsupported extension (expect .apk or .ipa)"}
                )
                continue
            if not zipfile.is_zipfile(fpath):
                analyses.append({"file": fpath.name, "error": "not a valid zip/apk/ipa container"})
                continue
            try:
                item = (
                    self._audit_apk(fpath, limit)
                    if ext == ".apk"
                    else self._audit_ipa(fpath, limit)
                )
            except Exception as exc:
                item = {"file": fpath.name, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            analyses.append(item)
            if item.get("secrets"):
                record_weak_signal(
                    ctx,
                    tool=self.name,
                    signal_type="mobile_hardcoded_secret",
                    location=f"{fpath.name}",
                    summary=f"{fpath.name}: {len(item['secrets'])} masked hard-coded secret candidate(s)",
                    evidence={
                        "file": fpath.name,
                        "secrets": item["secrets"][:20],
                        "api_hosts": item.get("api_hosts", [])[:30],
                    },
                )
            if item.get("api_hosts"):
                record_weak_signal(
                    ctx,
                    tool=self.name,
                    signal_type="mobile_api_inventory",
                    location=f"{fpath.name}",
                    summary=f"{fpath.name}: {len(item.get('api_hosts', []))} API host candidates for auth_matrix",
                    evidence={
                        "file": fpath.name,
                        "api_hosts": item.get("api_hosts", [])[:80],
                        "urls": item.get("urls", [])[:40],
                    },
                )
        ok = [a for a in analyses if not a.get("error")]
        total_secrets = sum(len(a.get("secrets") or []) for a in ok)
        total_hosts = sum(len(a.get("api_hosts") or []) for a in ok)
        result: dict[str, Any] = {
            "status": "success" if ok else "error",
            "tool": self.name,
            "files_audited": len(ok),
            "secrets_count": total_secrets,
            "api_hosts_count": total_hosts,
            "findings_count": total_secrets,
            "analyses": analyses,
            "next_tool_hints": [
                {
                    "tool": "auth_matrix",
                    "reason": "把 api_hosts/urls 回流到授权接口权限矩阵（仅同范围目标）。",
                },
                {
                    "tool": "record_weak_signal",
                    "reason": "对导出组件/JSBridge/ATS 例外写入弱信号，再转假设由 Critic 复核；SSL Pinning/Frida 动态绕过不在本工具范围。",
                },
            ],
        }
        if len(analyses) == 1:
            result.update({k: v for k, v in analyses[0].items() if k not in {"status", "tool"}})
        return result
