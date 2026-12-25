{
  lib,
  python3Packages,
  fetchFromGitHub,
}:

python3Packages.buildPythonApplication rec {
  pname = "logspecter";
  version = "1.2.2";
  pyproject = true;

  src = fetchFromGitHub {
    owner = "Jeffy123-zhu";
    repo = "logspecter";
    tag = "v${version}";
    # Run `nix-prefetch-github Jeffy123-zhu logspecter --rev v1.2.2` to fill exact SRI hash:
    hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  };

  build-system = with python3Packages; [
    hatchling
  ];

  dependencies = with python3Packages; [
    orjson
    pyyaml
    rich
    typer
  ];

  nativeCheckInputs = with python3Packages; [
    hypothesis
    pytestCheckHook
  ];

  # Exclude platform-extra tests requiring optional Starlette/Uvicorn dependencies
  disabledTestPaths = [
    "tests/test_asset_inventory.py"
    "tests/test_chat_soft_landing.py"
    "tests/test_chat_ui.py"
    "tests/test_core_bridge.py"
    "tests/test_llm_gateway.py"
    "tests/test_orchestra.py"
    "tests/test_platform.py"
    "tests/test_policy.py"
    "tests/test_tools_ext_dast.py"
    "tests/test_tools_ext_schema_auth.py"
    "tests/test_vault_stateful.py"
    "tests/test_whitebox.py"
    "tests/test_write_approval_ui.py"
  ];

  pythonImportsCheck = [
    "logspecter"
    "logspecter.blast_radius"
    "logspecter.mcp_server"
    "logspecter.specterql"
  ];

  meta = {
    description = "Schema-aware secret scanner, SpecterQL engine, and multi-cloud blast-radius analyzer for cloud logs";
    homepage = "https://github.com/Jeffy123-zhu/logspecter";
    changelog = "https://github.com/Jeffy123-zhu/logspecter/releases/tag/v${version}";
    license = lib.licenses.asl20;
    maintainers = with lib.maintainers; [ ];
    mainProgram = "logspecter";
  };
}
