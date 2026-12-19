"""LogSpecter 插件 SDK 协议定义（API v1）。

所有扩展点均基于 ``typing.Protocol``（结构化子类型），第三方插件无需继承基类，
只需提供 ``meta: PluginMeta`` 与对应方法即可通过 ``entry_points`` 或 ``--plugin``
接入扫描管线。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from logspecter.findings import Finding
from logspecter.rules import Rule

__all__ = [
    "SDK_API_VERSION",
    "ExporterPlugin",
    "PluginMeta",
    "RuleProviderPlugin",
    "SchemaExtractorPlugin",
    "ValidationVerdict",
    "ValidatorPlugin",
]

SDK_API_VERSION = 1


@dataclass(slots=True, frozen=True)
class PluginMeta:
    """插件元信息。"""

    name: str
    version: str = "0.1.0"
    api_version: int = SDK_API_VERSION
    description: str = ""
    author: str = ""


@dataclass(slots=True, frozen=True)
class ValidationVerdict:
    """后置校验插件对单条命中的裁决结果。"""

    keep: bool = True
    confidence_delta: float = 0.0
    evidence: tuple[str, ...] = ()


@runtime_checkable
class RuleProviderPlugin(Protocol):
    """自定义规则提供者插件。"""

    meta: PluginMeta

    def load_rules(self) -> Sequence[Rule]: ...


@runtime_checkable
class SchemaExtractorPlugin(Protocol):
    """自定义云端/应用日志 Schema 抽取插件。"""

    meta: PluginMeta
    schema_name: str

    def matches(self, record: Mapping[str, Any]) -> bool: ...

    def extract(self, record: Mapping[str, Any]) -> dict[str, str]: ...


@runtime_checkable
class ValidatorPlugin(Protocol):
    """命中后置校验插件（如离线校验和、自定义白名单、上下文加权）。"""

    meta: PluginMeta

    def validate(self, finding: Finding) -> ValidationVerdict: ...


@runtime_checkable
class ExporterPlugin(Protocol):
    """自定义报告导出格式插件。"""

    meta: PluginMeta
    format_name: str

    def render(self, result: Any, *, include_secret: bool = False) -> str: ...
