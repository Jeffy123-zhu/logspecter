<#
.SYNOPSIS
    一键启动 OpenAI 兼容高可用主备路由网关 (llm_gateway.py)。
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$GatewayScript = Join-Path $RepoRoot "llm_gateway.py"

if (-not (Test-Path $VenvPython)) {
    throw "未找到虚拟环境 Python: $VenvPython"
}
if (-not (Test-Path $GatewayScript)) {
    throw "未找到网关入口脚本: $GatewayScript"
}

if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
    $env:LLM_GATEWAY_CONFIG = (Resolve-Path $ConfigPath).Path
}

Write-Host "=== 启动 LogSpecter LLM 主备路由网关 ===" -ForegroundColor Cyan
Set-Location $RepoRoot
& $VenvPython $GatewayScript
exit $LASTEXITCODE
