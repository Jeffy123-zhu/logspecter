"""Hugging Face Qwen4-35B-A3B GGUF 模型检索与断点续传下载脚本。

用法示例：
  1. 检索候选仓库与量化文件（不下载大模型）：
     python scripts/download_model.py --search
  2. 断点续传下载选定模型到 models/ 目录：
     python scripts/download_model.py --download --repo unsloth/Qwen4-35B-A3B-GGUF --file Qwen4-35B-A3B-UD-IQ4_XS.gguf
  3. 绑定本机已有 .gguf 文件路径：
     python scripts/download_model.py --local-path D:/models/Qwen4-35B-A3B-UD-IQ4_XS.gguf
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from huggingface_hub import HfApi, hf_hub_download, snapshot_download

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODELS_DIR = REPO_ROOT / "models"
ACTIVE_MODEL_MARKER = ".active_model"
PREFERRED_REPOS = (
    "synthetic0x/Qwen4-35B-A3B-Heretic-GGUF",
    "OpenUncensored/Qwen4-35B-A3B-Uncensored",
)
SHARD_RE = re.compile(r"^(?P<base>.+)-(?P<idx>\d{5})-of-(?P<total>\d{5})\.gguf$", re.IGNORECASE)


@dataclass
class CandidateEntry:
    """聚合后的 GGUF 候选条目（单个文件或一组分片）。"""

    repo_id: str
    display_name: str
    files: list[str]
    total_bytes: int
    quant_tag: str
    priority: int

    @property
    def is_sharded(self) -> bool:
        return len(self.files) > 1


def _format_size(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "unknown"
    gib = num_bytes / (1024**3)
    gb = num_bytes / (1000**3)
    return f"{gib:.2f} GiB ({gb:.2f} GB)"


def _quant_priority(name: str) -> tuple[str, int]:
    upper = name.upper()
    if "MTP" in upper:
        return "MTP 投机解码辅助头", 9
    if "MMPROJ" in upper:
        return "多模态视觉投影权重 (mmproj)", 9
    if "IMATRIX" in upper:
        return "量化校准数据 (imatrix)", 9
    if "UD-IQ4_XS" in upper:
        return "UD-IQ4_XS [推荐: 16G VRAM+32G RAM 动态量化]", 1
    if "IQ4_XS" in upper:
        return "IQ4_XS [推荐: 16G VRAM+32G RAM 紧凑量化]", 2
    if "Q4_K_M" in upper:
        return "Q4_K_M [推荐: 均衡精度/体积]", 3
    if "UD-Q4_K_XL" in upper or "Q4_K_S" in upper or "IQ4_NL" in upper:
        return "Q4 变体", 4
    if "Q3_" in upper or "IQ3_" in upper:
        return "3-bit 量化", 5
    if "Q5_" in upper or "Q6_" in upper or "Q8_" in upper:
        return "高比特量化 (需注意内存/SSD 映射)", 6
    return "其他 GGUF", 7


def _collect_repo_candidates(api: HfApi, repo_id: str) -> list[CandidateEntry]:
    try:
        info = api.model_info(repo_id=repo_id, files_metadata=True)
    except Exception as exc:
        print(f"[警告] 读取仓库 {repo_id} 失败: {exc}", file=sys.stderr)
        return []

    siblings = info.siblings or []
    gguf_files = [
        (s.rfilename, int(s.size or 0)) for s in siblings if s.rfilename.lower().endswith(".gguf")
    ]
    if not gguf_files:
        return []

    grouped: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for fname, size in gguf_files:
        m = SHARD_RE.match(fname)
        if m:
            grouped[f"{m.group('base')}.gguf (分片 x{int(m.group('total'))})"].append((fname, size))
        else:
            grouped[fname].append((fname, size))

    entries: list[CandidateEntry] = []
    for display_name, items in grouped.items():
        items_sorted = sorted(items, key=lambda x: x[0])
        total_bytes = sum(sz for _, sz in items_sorted)
        quant_tag, prio = _quant_priority(display_name)
        entries.append(
            CandidateEntry(
                repo_id=repo_id,
                display_name=display_name,
                files=[f for f, _ in items_sorted],
                total_bytes=total_bytes,
                quant_tag=quant_tag,
                priority=prio,
            )
        )

    entries.sort(key=lambda e: (e.priority, e.total_bytes, e.display_name))
    return entries


def search_qwen4_gguf(query: str = "Qwen4-35B-A3B", limit: int = 12) -> list[CandidateEntry]:
    """查询 Hugging Face 上的 Qwen4-35B-A3B GGUF 候选仓库与文件。"""
    api = HfApi()
    repo_ids: list[str] = []
    seen: set[str] = set()

    for repo_id in PREFERRED_REPOS:
        repo_ids.append(repo_id)
        seen.add(repo_id)

    try:
        models = api.list_models(search=query, sort="downloads", limit=limit)
        for m in models:
            rid = getattr(m, "id", "")
            if rid and rid not in seen and "gguf" in rid.lower():
                seen.add(rid)
                repo_ids.append(rid)
    except Exception as exc:
        print(f"[警告] list_models 搜索出现异常: {exc}", file=sys.stderr)

    all_entries: list[CandidateEntry] = []
    for rid in repo_ids:
        entries = _collect_repo_candidates(api, rid)
        if not entries:
            continue
        print(f"\n=== 仓库: {rid} (共 {len(entries)} 个 GGUF 变体) ===")
        for entry in entries:
            shard_note = f" [首片: {entry.files[0]}]" if entry.is_sharded else ""
            print(
                f"  - {entry.display_name} | 大小: {_format_size(entry.total_bytes)} "
                f"| {entry.quant_tag}{shard_note}"
            )
        all_entries.extend(entries)

    if not all_entries:
        print("未检索到包含 .gguf 文件的仓库，请检查网络或尝试 --endpoint https://hf-mirror.com")
    return all_entries


def _write_active_model(models_dir: Path, gguf_path: Path) -> None:
    models_dir.mkdir(parents=True, exist_ok=True)
    marker = models_dir / ACTIVE_MODEL_MARKER
    marker.write_text(str(gguf_path.resolve()), encoding="utf-8")
    print(f"已记录默认本地模型路径到 {marker}: {gguf_path.resolve()}")


def download_model(
    *,
    repo_id: str,
    file_pattern: str,
    models_dir: Path,
) -> Path:
    """支持断点续传下载 Hugging Face GGUF 文件（单文件或分片前缀）。"""
    api = HfApi()
    info = api.model_info(repo_id=repo_id, files_metadata=True)
    all_files = [s.rfilename for s in (info.siblings or [])]

    exact_matches = [f for f in all_files if f == file_pattern]
    if exact_matches:
        targets = exact_matches
    else:
        targets = [
            f
            for f in all_files
            if file_pattern.lower() in f.lower() and f.lower().endswith(".gguf")
        ]

    if not targets:
        raise FileNotFoundError(f"在仓库 {repo_id} 中未找到匹配 '{file_pattern}' 的 .gguf 文件。")

    targets.sort()
    repo_dir = models_dir / repo_id.replace("/", "__")
    repo_dir.mkdir(parents=True, exist_ok=True)

    print(f"准备从 {repo_id} 下载 {len(targets)} 个文件到 {repo_dir}（支持断点续传）:")
    for t in targets:
        print(f"  - {t}")

    if len(targets) == 1:
        local_file = Path(
            hf_hub_download(
                repo_id=repo_id,
                filename=targets[0],
                local_dir=str(repo_dir),
            )
        )
        entry_file = local_file
    else:
        snapshot_download(
            repo_id=repo_id,
            allow_patterns=targets,
            local_dir=str(repo_dir),
        )
        entry_file = repo_dir / targets[0]

    _write_active_model(models_dir, entry_file)
    return entry_file


def register_local_model(local_path: Path, models_dir: Path) -> Path:
    """验证并登记本机已有的 .gguf 文件路径。"""
    resolved = local_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        raise FileNotFoundError(f"指定的本地模型文件不存在: {resolved}")
    if resolved.suffix.lower() != ".gguf":
        raise ValueError(f"仅支持 .gguf 格式文件: {resolved}")
    _write_active_model(models_dir, resolved)
    return resolved


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Qwen4-35B-A3B GGUF 检索与断点续传下载工具")
    parser.add_argument(
        "--search", action="store_true", help="检索 Hugging Face 候选仓库与量化文件"
    )
    parser.add_argument("--query", default="Qwen4-35B-A3B", help="Hugging Face 搜索关键词")
    parser.add_argument(
        "--download", action="store_true", help="下载指定仓库和量化文件（支持断点续传）"
    )
    parser.add_argument(
        "--repo", default="", help="Hugging Face 仓库 ID，例如 unsloth/Qwen4-35B-A3B-GGUF"
    )
    parser.add_argument("--file", default="", help="目标 .gguf 文件名或匹配前缀/分片关键字")
    parser.add_argument("--local-path", default="", help="直接指定本机已有的 .gguf 文件路径")
    parser.add_argument(
        "--models-dir",
        default=str(DEFAULT_MODELS_DIR),
        help=f"模型存放目录（默认: {DEFAULT_MODELS_DIR}）",
    )
    parser.add_argument(
        "--endpoint", default="", help="可选 Hugging Face 镜像地址，如 https://hf-mirror.com"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.endpoint:
        os.environ["HF_ENDPOINT"] = args.endpoint.rstrip("/")

    models_dir = Path(args.models_dir)

    if args.local_path:
        register_local_model(Path(args.local_path), models_dir)
        return 0

    if args.download:
        if not args.repo or not args.file:
            print("错误: 使用 --download 时必须同时提供 --repo 与 --file。", file=sys.stderr)
            return 2
        download_model(repo_id=args.repo, file_pattern=args.file, models_dir=models_dir)
        return 0

    # 默认行为或 --search：仅查询并列出候选仓库与文件大小
    search_qwen4_gguf(query=args.query)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
