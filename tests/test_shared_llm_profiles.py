"""LLM profiles are operator-global: every company uses the same model config.

Company databases keep findings/assets/conversations isolated, but provider
profiles (Gemini / DeepSeek / Ollama) live in one shared sidecar store inside
the programmes root. Existing per-company profiles are migrated once.
"""
from __future__ import annotations

from pathlib import Path

from logspecter.platform.llm_client import LLMClient
from logspecter.platform.programs import SHARED_LLM_DB_NAME, ProgramRegistry, SwitchablePlatformDB


def test_shared_llm_profiles_are_visible_to_every_company(tmp_path: Path) -> None:
    registry = ProgramRegistry(root=tmp_path)

    # Legacy state: only company "alpha" exists and already has an active profile.
    alpha = registry.db_for("alpha")
    created = alpha.create_llm_profile(
        {
            "name": "Google Gemini (Tier 1 Pro)",
            "format": "gemini",
            "model": "gemini-4-neon",
            "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
            "api_key": "test-key-not-a-real-secret",
            "is_active": True,
        }
    )
    assert created["is_active"] == 1

    proxy = SwitchablePlatformDB(registry)
    shared_path = tmp_path / SHARED_LLM_DB_NAME

    # Shared store was bootstrapped from alpha and exposes the active profile.
    shared_profiles = proxy.list_llm_profiles()
    assert shared_path.exists(), "shared LLM store was not created"
    assert len(shared_profiles) == 1
    assert shared_profiles[0]["name"] == "Google Gemini (Tier 1 Pro)"
    assert shared_profiles[0]["is_active"] == 1
    assert "api_key" not in shared_profiles[0]

    # Brand-new company "beta" (never had profiles) immediately sees the active Gemini config.
    for company in ("beta", "zecible", "alpha"):
        proxy.registry.set_current(company)
        cfg = proxy.get_active_llm_config()
        assert cfg["model"] == "gemini-4-neon"
        assert cfg["format"] == "gemini"
        assert cfg["api_key"] == "test-key-not-a-real-secret"
        llm = LLMClient.from_config(cfg)
        assert llm.enabled, f"{company} should have an enabled remote LLM"

    # A profile created/activated in beta is the same shared list seen from alpha.
    proxy.registry.set_current("beta")
    second = proxy.create_llm_profile(
        {
            "name": "DeepSeek Fallback",
            "format": "openai",
            "model": "deepseek-chat",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-test-only",
            "is_active": False,
        }
    )
    proxy.activate_llm_profile(second["id"])
    proxy.registry.set_current("alpha")
    assert {p["name"] for p in proxy.list_llm_profiles()} == {
        "Google Gemini (Tier 1 Pro)",
        "DeepSeek Fallback",
    }
    assert proxy.get_active_llm_config()["model"] == "deepseek-chat"

    # Company DBs themselves remain isolated: the per-company tables were never rewritten.
    assert registry.db_for("alpha").list_llm_profiles()[0]["name"] == "Google Gemini (Tier 1 Pro)"
    assert len(registry.db_for("alpha").list_llm_profiles()) == 1
    assert registry.db_for("beta").list_llm_profiles() == []
