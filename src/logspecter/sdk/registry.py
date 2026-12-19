"""插件注册表、发现机制与故障隔离执行器。"""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any

from logspecter.findings import Confidence, Finding
from logspecter.rules import Rule
from logspecter.sdk.protocols import (
    SDK_API_VERSION,
    ExporterPlugin,
    PluginMeta,
    RuleProviderPlugin,
    SchemaExtractorPlugin,
    ValidationVerdict,
    ValidatorPlugin,
)

__all__ = [
    "ENTRYPOINT_GROUP",
    "PluginLoadError",
    "PluginRegistry",
]

ENTRYPOINT_GROUP = "logspecter.plugins"


class PluginLoadError(RuntimeError):
    """插件加载、协议校验或版本不兼容错误。"""


class PluginRegistry:
    """管理已加载的 LogSpecter 插件，提供确定性顺序与故障隔离。"""

    def __init__(self, *, strict: bool = False) -> None:
        self.strict = strict
        self._plugins: dict[str, Any] = {}
        self._rule_providers: list[RuleProviderPlugin] = []
        self._schema_extractors: list[SchemaExtractorPlugin] = []
        self._validators: list[ValidatorPlugin] = []
        self._exporters: dict[str, ExporterPlugin] = {}
        self.errors: list[str] = []

    # ------------------------------------------------------------------ 注册与发现

    def register(self, plugin: Any) -> None:
        """注册单个插件实例并校验其 API 版本与协议实现。"""
        meta = getattr(plugin, "meta", None)
        if not isinstance(meta, PluginMeta):
            raise PluginLoadError(f"插件 {plugin!r} 缺少有效的 PluginMeta 属性 `meta`")
        if not meta.name or not meta.name.strip():
            raise PluginLoadError("插件 meta.name 不能为空")
        if meta.api_version != SDK_API_VERSION:
            raise PluginLoadError(
                f"插件 {meta.name!r} API 版本不兼容: {meta.api_version} != {SDK_API_VERSION}"
            )
        if meta.name in self._plugins:
            raise PluginLoadError(f"插件名称重复: {meta.name!r}")

        matched_kind = False
        if isinstance(plugin, RuleProviderPlugin):
            self._rule_providers.append(plugin)
            matched_kind = True
        if isinstance(plugin, SchemaExtractorPlugin):
            self._schema_extractors.append(plugin)
            matched_kind = True
        if isinstance(plugin, ValidatorPlugin):
            self._validators.append(plugin)
            matched_kind = True
        if isinstance(plugin, ExporterPlugin):
            fmt = plugin.format_name.strip().lower()
            if not fmt:
                raise PluginLoadError(f"导出插件 {meta.name!r} 的 format_name 不能为空")
            self._exporters[fmt] = plugin
            matched_kind = True

        if not matched_kind:
            raise PluginLoadError(
                f"插件 {meta.name!r} 未实现任何已知协议 "
                "(RuleProvider/SchemaExtractor/Validator/Exporter)"
            )

        self._plugins[meta.name] = plugin

    def load_file(self, path: str | Path) -> list[Any]:
        """从本地 Python 文件加载插件。

        支持三种约定（按顺序检查）：
        1. ``register(registry: PluginRegistry) -> None`` 函数
        2. ``PLUGINS`` 可迭代对象
        3. ``PLUGIN`` 单个插件实例
        """
        file_path = Path(path).expanduser().resolve()
        if not file_path.is_file():
            raise PluginLoadError(f"插件文件不存在: {file_path}")

        digest = hashlib.sha256(str(file_path).encode("utf-8")).hexdigest()[:12]
        module_name = f"logspecter_ext_{file_path.stem}_{digest}"
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise PluginLoadError(f"无法为插件创建模块规范: {file_path}")

        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            raise PluginLoadError(f"加载插件模块 {file_path} 失败: {exc}") from exc

        before = set(self._plugins)
        hook = getattr(module, "register", None)
        if callable(hook):
            hook(self)
        elif hasattr(module, "PLUGINS"):
            for item in module.PLUGINS:
                self.register(item)
        elif hasattr(module, "PLUGIN"):
            self.register(module.PLUGIN)
        else:
            raise PluginLoadError(
                f"插件模块 {file_path} 未定义 register(registry)、PLUGINS 或 PLUGIN"
            )

        return [self._plugins[name] for name in self._plugins if name not in before]

    def load_entrypoints(self, group: str = ENTRYPOINT_GROUP) -> list[Any]:
        """通过 ``importlib.metadata.entry_points`` 发现已安装插件包。"""
        loaded: list[Any] = []
        eps = importlib.metadata.entry_points(group=group)
        for ep in sorted(eps, key=lambda e: e.name):
            try:
                obj = ep.load()
                if callable(obj) and not isinstance(getattr(obj, "meta", None), PluginMeta):
                    instance = obj()
                else:
                    instance = obj
                self.register(instance)
                loaded.append(instance)
            except Exception as exc:
                msg = f"entry_point {ep.name!r} 加载失败: {exc}"
                if self.strict:
                    raise PluginLoadError(msg) from exc
                self.errors.append(msg)
        return loaded

    # ------------------------------------------------------------------ 查询与执行

    @property
    def rule_providers(self) -> tuple[RuleProviderPlugin, ...]:
        return tuple(self._rule_providers)

    @property
    def schema_extractors(self) -> tuple[SchemaExtractorPlugin, ...]:
        return tuple(self._schema_extractors)

    @property
    def validators(self) -> tuple[ValidatorPlugin, ...]:
        return tuple(self._validators)

    @property
    def exporters(self) -> dict[str, ExporterPlugin]:
        return dict(self._exporters)

    def get_exporter(self, format_name: str) -> ExporterPlugin | None:
        return self._exporters.get(format_name.strip().lower())

    def collect_rules(self) -> list[Rule]:
        """汇总所有 ``RuleProviderPlugin`` 提供的规则。"""
        rules: list[Rule] = []
        for provider in self._rule_providers:
            try:
                loaded = provider.load_rules()
                rules.extend(loaded)
            except Exception as exc:
                msg = f"plugin {provider.meta.name!r} load_rules failed: {exc}"
                if self.strict:
                    raise PluginLoadError(msg) from exc
                self.errors.append(msg)
        return rules

    def apply_validators(self, findings: Iterable[Finding]) -> tuple[list[Finding], list[str]]:
        """对命中列表依次执行 ``ValidatorPlugin``，返回过滤/加权后的命中与错误列表。"""
        if not self._validators:
            return list(findings), []

        kept: list[Finding] = []
        errors: list[str] = []
        for finding in findings:
            current = finding
            dropped = False
            for validator in self._validators:
                try:
                    verdict = validator.validate(current)
                    if not isinstance(verdict, ValidationVerdict):
                        raise TypeError(f"返回值不是 ValidationVerdict: {type(verdict).__name__}")
                except Exception as exc:
                    msg = f"plugin {validator.meta.name!r} validate failed: {exc}"
                    if self.strict:
                        raise PluginLoadError(msg) from exc
                    errors.append(msg)
                    continue

                if not verdict.keep:
                    dropped = True
                    break

                if abs(verdict.confidence_delta) > 1e-9 or verdict.evidence:
                    new_score = round(
                        min(max(current.confidence_score + verdict.confidence_delta, 0.0), 1.0), 4
                    )
                    current = replace(
                        current,
                        confidence_score=new_score,
                        confidence=Confidence.from_score(new_score),
                        evidence=current.evidence + tuple(verdict.evidence),
                    )
            if not dropped:
                kept.append(current)
        return kept, errors

    def describe(self) -> list[dict[str, Any]]:
        """输出已注册插件清单，供 CLI ``plugins list/check`` 展示。"""
        rows: list[dict[str, Any]] = []
        for name, plugin in self._plugins.items():
            meta: PluginMeta = plugin.meta
            kinds: list[str] = []
            if isinstance(plugin, RuleProviderPlugin):
                kinds.append("rules")
            if isinstance(plugin, SchemaExtractorPlugin):
                kinds.append(f"schema:{plugin.schema_name}")
            if isinstance(plugin, ValidatorPlugin):
                kinds.append("validator")
            if isinstance(plugin, ExporterPlugin):
                kinds.append(f"exporter:{plugin.format_name}")
            rows.append(
                {
                    "name": name,
                    "version": meta.version,
                    "api_version": meta.api_version,
                    "kinds": kinds,
                    "description": meta.description,
                    "author": meta.author,
                }
            )
        return rows
