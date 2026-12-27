<#
.SYNOPSIS
    一键启动本地 llama-server 备用模型服务（适配 RTX 5060 Ti 16GB VRAM + 32GB RAM + Qwen4-35B-A3B MoE/Engram）。
.DESCRIPTION
    已根据 tools/llama-cpp/llama-server.exe --help 校验所有命令行参数：
      --host / --port / --ctx-size / --jinja / --flash-attn on
      --cache-type-k / --cache-type-v / --load-mode / --lazy-mode
      --n-gpu-layers / --n-cpu-moe / --override-tensor / --fit / --alias
#>

[CmdletBinding()]
param(
    [string]$ModelPath = "",
    [string]$HostAddr = "127.0.0.1",
    [int]$Port = 8080,
    [int]$CtxSize = 32768,
    [int]$NCpuMoe = 24,
    [string]$OverrideTensor = "per_layer_token_embd=CPU",
    [string]$LoadMode = "mmap",
    [string]$LazyMode = "auto",
    [string]$CacheTypeK = "q8_0",
    [string]$CacheTypeV = "q8_0",
    [string]$FitMode = "on",
    [string]$Alias = "qwen4-35b-a3b",
    [string]$ServerExe = "",
    [string[]]$ExtraArgs = @()
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ServerExe)) {
    $ServerExe = Join-Path $RepoRoot "tools\llama-cpp\llama-server.exe"
}

if (-not (Test-Path $ServerExe)) {
    $onPath = Get-Command "llama-server.exe" -ErrorAction SilentlyContinue
    if ($onPath) {
        $ServerExe = $onPath.Source
    } else {
        throw "未找到 llama-server.exe ($ServerExe)。请先运行: powershell -ExecutionPolicy Bypass -File .\scripts\setup_local_llm.ps1"
    }
}

$ModelsDir = Join-Path $RepoRoot "models"
$ActiveMarker = Join-Path $ModelsDir ".active_model"
$DefaultModelRelPath = "models\synthetic0x__Qwen4-35B-A3B-Heretic-GGUF\Qwen4-35B-A3B-Heretic-IQ4_XS.gguf"
$DefaultModelPath = Join-Path $RepoRoot $DefaultModelRelPath

if ([string]::IsNullOrWhiteSpace($ModelPath)) {
    if (Test-Path $ActiveMarker) {
        $candidate = (Get-Content -Path $ActiveMarker -Raw).Trim()
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path $candidate)) {
            $ModelPath = $candidate
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ModelPath) -and (Test-Path $DefaultModelPath)) {
    $ModelPath = $DefaultModelPath
}

if ([string]::IsNullOrWhiteSpace($ModelPath) -and (Test-Path $ModelsDir)) {
    $ggufCandidates = Get-ChildItem -Path $ModelsDir -Filter "*.gguf" -Recurse -File | Where-Object {
        $n = $_.Name.ToLowerInvariant()
        (-not $n.StartsWith("mmproj")) -and (-not $n.StartsWith("mtp-")) -and (-not $n.StartsWith("imatrix"))
    } | Sort-Object Name

    # 若存在分片文件（*-00001-of-*.gguf），优先取第 1 分片
    $firstShard = $ggufCandidates | Where-Object { $_.Name -match "-00001-of-[0-9]{5}\.gguf$" } | Select-Object -First 1
    if ($firstShard) {
        $ModelPath = $firstShard.FullName
    } else {
        $firstSingle = $ggufCandidates | Select-Object -First 1
        if ($firstSingle) {
            $ModelPath = $firstSingle.FullName
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ModelPath) -or -not (Test-Path $ModelPath)) {
    Write-Error (
        "未找到可用的本地 .gguf 模型文件。请先执行以下任一步骤：`n" +
        "  1. 检索候选模型: .\.venv\Scripts\python.exe .\scripts\download_model.py --search`n" +
        "  2. 下载选定模型: .\.venv\Scripts\python.exe .\scripts\download_model.py --download --repo <repo> --file <file>`n" +
        "  3. 或直接传入本地路径: powershell -ExecutionPolicy Bypass -File .\scripts\start_local_llm.ps1 -ModelPath 'D:\path\to\model.gguf'"
    )
    exit 1
}

$ResolvedModel = (Resolve-Path $ModelPath).Path

$ServerArgs = @(
    "-m", $ResolvedModel,
    "--host", $HostAddr,
    "--port", "$Port",
    "--ctx-size", "$CtxSize",
    "--jinja",
    "--flash-attn", "on",
    "--cache-type-k", $CacheTypeK,
    "--cache-type-v", $CacheTypeV,
    "--load-mode", $LoadMode,
    "--lazy-mode", $LazyMode,
    "--n-gpu-layers", "all",
    "--n-cpu-moe", "$NCpuMoe",
    "--fit", $FitMode,
    "--alias", $Alias
)

if (-not [string]::IsNullOrWhiteSpace($OverrideTensor)) {
    $ServerArgs += @("-ot", $OverrideTensor)
}
if ($ExtraArgs -and $ExtraArgs.Count -gt 0) {
    $ServerArgs += $ExtraArgs
}

Write-Host "=== 启动本地 llama-server 备用模型服务 ===" -ForegroundColor Cyan
Write-Host "可执行文件: $ServerExe"
Write-Host "模型路径:   $ResolvedModel"
Write-Host "监听地址:   http://${HostAddr}:${Port}/v1 (alias=$Alias)"
Write-Host "显存/内存策略: ngl=all, n-cpu-moe=$NCpuMoe, ot=$OverrideTensor, load-mode=$LoadMode, lazy-mode=$LazyMode, ctx=$CtxSize, fa=on" -ForegroundColor Green

& $ServerExe @ServerArgs
exit $LASTEXITCODE
