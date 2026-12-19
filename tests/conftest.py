"""pytest 公共夹具。"""

from __future__ import annotations

import pytest

from logspecter.rules import RuleSet, load_ruleset
from logspecter.scanner import Scanner, ScanOptions

#: 测试统一使用的平台 token。``serve`` 默认会自动生成并落盘一个 token，
#: 但测试里每个用例都会自建 app，因此固定成常量并由夹具注入到 TestClient，
#: 这样既保留了鉴权中间件（可以单独写用例验证 401），又不影响既有用例。
TEST_PLATFORM_TOKEN = "pytest-platform-token"


@pytest.fixture(autouse=True)
def platform_token(monkeypatch: pytest.MonkeyPatch) -> str:
    """固定平台 token，并让所有 TestClient 自动带上 Authorization 头。"""
    monkeypatch.setenv("LOGSPECTER_PLATFORM_TOKEN", TEST_PLATFORM_TOKEN)

    try:
        from starlette.testclient import TestClient
    except ImportError:
        return TEST_PLATFORM_TOKEN

    if not getattr(TestClient, "_logspecter_token_patched", False):
        original_init = TestClient.__init__

        def patched_init(self, app, *args, **kwargs):  # type: ignore[no-untyped-def]
            headers = dict(kwargs.get("headers") or {})
            headers.setdefault("Authorization", f"Bearer {TEST_PLATFORM_TOKEN}")
            kwargs["headers"] = headers
            original_init(self, app, *args, **kwargs)

        TestClient.__init__ = patched_init  # type: ignore[method-assign]
        TestClient._logspecter_token_patched = True  # type: ignore[attr-defined]

    return TEST_PLATFORM_TOKEN


@pytest.fixture(autouse=True)
def stable_console_width(monkeypatch: pytest.MonkeyPatch) -> None:
    """固定终端宽度。

    Rich 会按实际终端宽度排版，窄终端下表格列会被压缩甚至折行，导致断言在不同
    CI runner 上表现不一致。这里统一钉死宽度，让渲染输出可复现。
    """
    monkeypatch.setenv("COLUMNS", "160")
    monkeypatch.setenv("LINES", "50")


@pytest.fixture(scope="session")
def ruleset() -> RuleSet:
    """内置规则集（会话级缓存，避免每个测试重新解析 YAML）。"""
    return load_ruleset()


@pytest.fixture(scope="session")
def full_ruleset(ruleset: RuleSet) -> RuleSet:
    """启用全部规则（含默认关闭的高噪声规则）。"""
    return ruleset.select(enable_all=True)


@pytest.fixture
def scanner(ruleset: RuleSet) -> Scanner:
    return Scanner(ruleset, ScanOptions())


@pytest.fixture
def aggressive_scanner(full_ruleset: RuleSet) -> Scanner:
    return Scanner(full_ruleset, ScanOptions())
