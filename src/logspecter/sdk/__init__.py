"""LogSpecter 插件 SDK 公开入口。"""

from logspecter.sdk.protocols import (
    SDK_API_VERSION,
    ExporterPlugin,
    PluginMeta,
    RuleProviderPlugin,
    SchemaExtractorPlugin,
    ValidationVerdict,
    ValidatorPlugin,
)
from logspecter.sdk.registry import ENTRYPOINT_GROUP, PluginLoadError, PluginRegistry

__all__ = [
    "ENTRYPOINT_GROUP",
    "SDK_API_VERSION",
    "ExporterPlugin",
    "PluginLoadError",
    "PluginMeta",
    "PluginRegistry",
    "RuleProviderPlugin",
    "SchemaExtractorPlugin",
    "ValidationVerdict",
    "ValidatorPlugin",
]
