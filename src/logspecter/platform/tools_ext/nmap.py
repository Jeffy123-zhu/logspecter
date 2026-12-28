"""Nmap 端口与服务版本探测插件（支持 service / fast / top100 模式）。"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, ClassVar

from logspecter.platform.tools import BaseCLITool, ToolContext

_ALLOWED_SCAN_MODES = {"service", "fast", "top100"}
_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_SAFE_PORTS_RE = re.compile(r"^[0-9,TU:-]+$")


class NmapScanTool(BaseCLITool):
    name = "nmap_scan"
    category = "recon"
    description = (
        "Run Nmap port and service version discovery against an authorized host/IP/CIDR "
        "('service', 'fast', or 'top100'). Trigger & anti-pattern: ONLY use for non-standard port or "
        "infrastructure service exposure checks on suspected direct/non-CDN subdomains (e.g., dev/sql/admin) "
        "or authorized IPs; NEVER blindly scan known CDN-fronted main sites. Upstream: asset_discover "
        "or create_assessment_task. Downstream: js_api_extract, http_replay, or report_finding."
    )
    description_zh = "仅用于非标端口/基础服务暴露面探测（如 dev/sql/admin 等疑似直连非 CDN 子域或授权 IP），不要对已知 CDN 托管的主站盲扫；常接在 asset_discover 之后。"
    binary = "nmap"
    install_hint = "Install nmap: https://nmap.org"
    timeout_seconds = 120
    success_exit_codes = (0,)
    output_file_flag = "-oX"
    output_file_suffix = ".xml"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Authorized IP, CIDR, or hostname",
            },
            "ports": {
                "type": "string",
                "default": "80,443,8000,8080,8443",
                "description": "Comma-separated ports or ranges for service mode",
            },
            "scan_mode": {
                "type": "string",
                "enum": ["service", "fast", "top100"],
                "default": "service",
                "description": "Nmap scan mode: 'service' (-sV -p), 'fast' (-F), or 'top100' (--top-ports 100)",
            },
        },
        "required": ["target"],
    }

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        target = str(args.get("target") or "").strip()
        if not target:
            return "target 不能为空"
        if target.startswith("-") or not _SAFE_TARGET_RE.match(target):
            return f"非法 target 参数: {target}"

        scan_mode = str(args.get("scan_mode") or "service").strip().lower()
        if scan_mode not in _ALLOWED_SCAN_MODES:
            return f"scan_mode 仅支持 service | fast | top100，收到: {scan_mode}"

        ports = str(args.get("ports") or "80,443,8000,8080,8443").strip()
        if scan_mode == "service" and not ports:
            return "service 模式下 ports 不能为空"
        if ports and (ports.startswith("-") or not _SAFE_PORTS_RE.match(ports)):
            return f"非法 ports 参数: {ports}"
        return None

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        target = str(args.get("target") or "").strip()
        scan_mode = str(args.get("scan_mode") or "service").strip().lower()
        ports = str(args.get("ports") or "80,443,8000,8080,8443").strip()

        if scan_mode == "fast":
            return self.resolve_binary_cmd(["-F", "-T4", target])
        if scan_mode == "top100":
            return self.resolve_binary_cmd(["--top-ports", "100", "-sV", "-T4", target])
        return self.resolve_binary_cmd(["-sV", "-T4", "-p", ports, target])

    @staticmethod
    def _parse_open_ports(stdout: str, fallback_target: str) -> list[dict[str, Any]]:
        open_ports: list[dict[str, Any]] = []
        xml_start = stdout.find("<nmaprun")
        if xml_start != -1:
            try:
                root = ET.fromstring(stdout[xml_start:])
                for host_el in root.findall("host"):
                    addr_el = host_el.find("address")
                    host_addr = (
                        addr_el.get("addr", fallback_target)
                        if addr_el is not None
                        else fallback_target
                    )
                    for port_el in host_el.findall("./ports/port"):
                        state_el = port_el.find("state")
                        state = state_el.get("state", "") if state_el is not None else ""
                        if state != "open":
                            continue
                        svc_el = port_el.find("service")
                        open_ports.append(
                            {
                                "host": host_addr,
                                "port": int(port_el.get("portid", 0) or 0),
                                "protocol": port_el.get("protocol", "tcp"),
                                "state": state,
                                "service": svc_el.get("name", "") if svc_el is not None else "",
                                "product": svc_el.get("product", "") if svc_el is not None else "",
                                "version": svc_el.get("version", "") if svc_el is not None else "",
                            }
                        )
                return open_ports
            except ET.ParseError:
                pass

        for line in stdout.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) < 3 or parts[1] != "open" or "/" not in parts[0]:
                continue
            port_text, _, protocol = parts[0].partition("/")
            if not port_text.isdigit() or protocol not in {"tcp", "udp"}:
                continue
            open_ports.append(
                {
                    "host": fallback_target,
                    "port": int(port_text),
                    "protocol": protocol,
                    "state": "open",
                    "service": parts[2],
                    "product": parts[3].strip() if len(parts) > 3 else "",
                    "version": "",
                }
            )
        return open_ports

    def parse_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        args: dict[str, Any],
        ctx: ToolContext,
    ) -> dict[str, Any]:
        target = str(args.get("target") or "").strip()
        scan_mode = str(args.get("scan_mode") or "service").strip().lower()
        combined = f"{stdout}\n{stderr}".strip() if stderr else stdout.strip()
        open_ports = self._parse_open_ports(stdout, target)
        return {
            "status": "success" if code in self.success_exit_codes else "error",
            "tool": self.name,
            "target": target,
            "scan_mode": scan_mode,
            "exit_code": code,
            "findings_count": len(open_ports),
            "open_ports": open_ports[:200],
            "output": combined[: self.max_output_chars],
        }
