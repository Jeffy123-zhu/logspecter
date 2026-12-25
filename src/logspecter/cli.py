"""命令行入口（Typer）。

子命令：

* ``scan``      —— 主扫描命令，支持文件/目录/压缩包/stdin 管道。
* ``rules``     —— 规则库查看与校验。
* ``benchmark`` —— 生成合成日志并压测吞吐与内存，用于验证性能承诺。
* ``selftest``  —— 内置正/负样本自检，验证检出能力与降噪能力。

退出码约定（便于 CI 使用）：

* ``0`` 未发现达到阈值的泄露
* ``1`` 发现达到 ``--fail-on`` 阈值的泄露
* ``2`` 参数错误 / 输入不可读 / 规则非法
"""

from __future__ import annotations

import contextlib
import dataclasses
import enum
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TransferSpeedColumn,
)

from logspecter import __version__, engine, ingest, redos, report
from logspecter import redact as redact_mod
from logspecter.baseline import Baseline, BaselineError
from logspecter.findings import Severity
from logspecter.rules import RuleSet, RuleSyntaxError, load_ruleset
from logspecter.scanner import ScanOptions
from logspecter.sdk import PluginLoadError, PluginRegistry
from logspecter.structured import JSON_BACKEND
from logspecter.sysinfo import cpu_count, format_bytes

app = typer.Typer(
    name="logspecter",
    help="云端结构化日志的凭据泄露扫描器：正则 + 香农熵 + Schema 感知，流式低内存。",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
)
rules_app = typer.Typer(help="规则库查看与校验。", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
plugins_app = typer.Typer(help="插件 SDK 发现、列表与契约校验。", no_args_is_help=True)
app.add_typer(plugins_app, name="plugins")


def _version_callback(value: bool) -> None:
    if value:
        Console(highlight=False).print(f"logspecter {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: bool | None = typer.Option(
        None,
        "--version",
        "-V",
        help="显示程序版本号并退出。",
        callback=_version_callback,
        is_eager=True,  # 确保优先解析版本号，跳过其他参数检查
    ),
) -> None:
    pass


EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


class OutputFormat(str, enum.Enum):
    TABLE = "table"
    JSON = "json"
    CSV = "csv"
    SARIF = "sarif"


class FailOn(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    NONE = "none"


class ReaderMode(str, enum.Enum):
    MMAP = "mmap"
    BUFFERED = "buffered"


# --------------------------------------------------------------------------------------
# 工具函数
# --------------------------------------------------------------------------------------

_SIZE_UNITS = {
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
}


def parse_size(text: str) -> int:
    """解析 ``8MB`` / ``512k`` / ``1048576`` 这类大小表达式，返回字节数。

    Raises:
        ValueError: 无法解析或非正数。
    """
    raw = str(text).strip().lower().replace("_", "")
    if not raw:
        raise ValueError("大小不能为空")
    digits = raw
    unit = "b"
    for index, char in enumerate(raw):
        if not (char.isdigit() or char == "."):
            digits, unit = raw[:index], raw[index:]
            break
    if not digits:
        raise ValueError(f"无法解析大小: {text!r}")
    if unit not in _SIZE_UNITS:
        raise ValueError(f"未知单位 {unit!r}，可用: b/kb/mb/gb")
    value = int(float(digits) * _SIZE_UNITS[unit])
    if value <= 0:
        raise ValueError(f"大小必须为正数: {text!r}")
    return value


def _fail(console: Console, message: str) -> None:
    console.print(f"[bold red]错误[/] {escape(message)}")
    raise typer.Exit(EXIT_ERROR)


def _apply_entropy_override(ruleset, min_entropy: float | None):
    """用命令行给定的全局熵门限覆盖各规则（仅影响启用了熵校验的规则）。"""
    if min_entropy is None:
        return ruleset
    updated = []
    for rule in ruleset.rules:
        if rule.entropy.enabled:
            gate = dataclasses.replace(rule.entropy, min_entropy=min_entropy)
            updated.append(dataclasses.replace(rule, entropy=gate))
        else:
            updated.append(rule)
    return dataclasses.replace(ruleset, rules=tuple(updated))


def _build_ruleset(
    console: Console,
    *,
    rule_paths: list[str],
    builtin: bool,
    include: list[str],
    exclude: list[str],
    enable: list[str],
    packs: list[str],
    tags: list[str],
    min_severity: Severity | None,
    aggressive: bool,
    min_entropy: float | None,
    extra_rules: list | None = None,
):
    if not rule_paths and not builtin and extra_rules:
        ruleset = RuleSet(rules=tuple(extra_rules))
    else:
        try:
            ruleset = load_ruleset(rule_paths, include_builtin=builtin)
        except RuleSyntaxError as exc:
            _fail(console, str(exc))
            raise  # pragma: no cover - _fail 已抛出

        if extra_rules:
            ruleset = RuleSet(rules=ruleset.rules + tuple(extra_rules))

    ruleset = ruleset.select(
        include=include,
        exclude=exclude,
        enable=enable,
        packs=packs,
        tags=tags,
        min_severity=min_severity,
        enable_all=aggressive,
    )
    ruleset = _apply_entropy_override(ruleset, min_entropy)
    if not ruleset.enabled_rules():
        _fail(console, "筛选后没有任何启用的规则，请检查 --include-rule / --pack / --min-severity")
    return ruleset


# --------------------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------------------


@app.command(help="扫描日志文件、目录、压缩包或标准输入。")
def scan(
    paths: list[str] | None = typer.Argument(
        None,
        metavar="[PATHS]...",
        help="待扫描的文件或目录；'-' 表示标准输入。省略时若检测到管道则自动读 stdin。",
    ),
    rule_paths: list[str] | None = typer.Option(
        None, "--rules", "-r", help="附加 YAML 规则文件或目录（可重复，同 id 覆盖内置规则）。"
    ),
    builtin_rules: bool = typer.Option(
        True, "--builtin-rules/--no-builtin-rules", help="是否加载内置规则包。"
    ),
    include_rule: list[str] | None = typer.Option(
        None, "--include-rule", help="仅启用这些规则（支持 id / pack:名 / tag:名 / 通配符）。"
    ),
    exclude_rule: list[str] | None = typer.Option(None, "--exclude-rule", help="排除这些规则。"),
    enable_rule: list[str] | None = typer.Option(
        None, "--enable-rule", help="额外启用默认关闭的规则。"
    ),
    pack: list[str] | None = typer.Option(None, "--pack", help="仅使用指定规则包。"),
    tag: list[str] | None = typer.Option(None, "--tag", help="仅使用带指定标签的规则。"),
    aggressive: bool = typer.Option(
        False, "--aggressive", help="启用全部规则（含默认关闭的纯高熵规则），召回优先。"
    ),
    min_severity: FailOn | None = typer.Option(
        None, "--min-severity", help="只加载不低于该等级的规则。"
    ),
    min_entropy: float | None = typer.Option(
        None, "--min-entropy", help="全局覆盖香农熵门限（bit/char），仅影响启用熵校验的规则。"
    ),
    min_confidence: float = typer.Option(
        0.0, "--min-confidence", min=0.0, max=1.0, help="丢弃低于该置信度的命中。"
    ),
    workers: int | None = typer.Option(
        None, "--workers", "-j", help=f"并发进程数（默认自动，本机 {cpu_count()} 核）；1 为单进程。"
    ),
    chunk_size: str = typer.Option(
        "4MB", "--chunk-size", help="分块大小，决定内存上界与并行粒度（如 8MB / 512k）。"
    ),
    reader: ReaderMode = typer.Option(
        ReaderMode.MMAP, "--reader", help="可 seek 文件的读取方式：mmap 或 buffered。"
    ),
    structured: bool = typer.Option(
        True,
        "--structured/--no-structured",
        help="是否启用云原生 Schema 感知（JSON 路径 + 上下文）。",
    ),
    nested_json: bool = typer.Option(
        True, "--nested-json/--no-nested-json", help="是否递归解析内嵌的 JSON 字符串。"
    ),
    decode_base64: bool = typer.Option(
        False,
        "--decode-base64/--no-decode-base64",
        help="解码单层 Base64 / Base64URL 可打印文本并扫描其中的凭据。",
    ),
    max_line_bytes: str = typer.Option("256k", "--max-line-bytes", help="单行扫描字节上限。"),
    output_format: str = typer.Option(
        OutputFormat.TABLE.value,
        "--format",
        "-f",
        help="输出格式（table/json/csv/sarif 或插件自定义格式）。",
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", help="报告写入文件；省略则写标准输出。"
    ),
    plugin_paths: list[str] | None = typer.Option(
        None, "--plugin", help="加载本地 Python 插件文件（可重复）。"
    ),
    strict_plugins: bool = typer.Option(
        False, "--strict-plugins", help="插件加载或运行异常时立即失败退出。"
    ),
    show_secrets: bool = typer.Option(
        False, "--show-secrets", help="输出凭据明文（默认脱敏，请谨慎使用）。"
    ),
    baseline_path: str | None = typer.Option(
        None, "--baseline", help="基线文件，命中其中的指纹将被抑制。"
    ),
    write_baseline: str | None = typer.Option(
        None, "--write-baseline", help="把本次结果写成基线文件（用于 CI 只对新增泄露报警）。"
    ),
    fail_on: FailOn = typer.Option(
        FailOn.HIGH, "--fail-on", help="达到该等级即以退出码 1 结束；none 表示永不失败。"
    ),
    stats: bool = typer.Option(False, "--stats", help="输出吞吐、内存峰值与降噪统计。"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="为每条命中输出完整证据面板。"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="只输出报告本体，不打印进度与摘要。"),
    progress_bar: bool = typer.Option(True, "--progress/--no-progress", help="是否显示进度条。"),
    recursive: bool = typer.Option(True, "--recursive/--no-recursive", help="目录是否递归遍历。"),
    all_files: bool = typer.Option(
        False, "--all-files", help="遍历目录时纳入所有文件（默认只看常见日志后缀）。"
    ),
) -> None:
    fmt_normalized = output_format.strip().lower()
    # 报告走 stdout 时，所有交互信息必须走 stderr，否则会污染管道输出。
    to_stdout = output is None and fmt_normalized != OutputFormat.TABLE.value
    ui = Console(stderr=to_stdout, highlight=False, soft_wrap=False)
    out_console = Console(highlight=False)

    registry: PluginRegistry | None = None
    loaded_plugin_paths = tuple(str(Path(p).expanduser().resolve()) for p in (plugin_paths or []))
    if loaded_plugin_paths or strict_plugins:
        registry = PluginRegistry(strict=strict_plugins)
        try:
            registry.load_entrypoints()
            for p_path in loaded_plugin_paths:
                registry.load_file(p_path)
        except PluginLoadError as exc:
            _fail(ui, f"插件加载失败: {exc}")
            return
    else:
        # 自动探测 entry_points（若有已安装插件则启用）
        probe_registry = PluginRegistry(strict=False)
        if probe_registry.load_entrypoints():
            registry = probe_registry

    allowed_formats = {f.value for f in OutputFormat}
    if registry is not None:
        allowed_formats |= set(registry.exporters)
    if fmt_normalized not in allowed_formats:
        _fail(ui, f"未知输出格式 {output_format!r}，可选: {', '.join(sorted(allowed_formats))}")
        return

    try:
        chunk_bytes = parse_size(chunk_size)
        line_limit = parse_size(max_line_bytes)
    except ValueError as exc:
        _fail(ui, str(exc))
        return

    raw_paths = list(paths or [])
    if not raw_paths:
        if sys.stdin is not None and not sys.stdin.isatty():
            raw_paths = [ingest.STDIN_SENTINEL]
        else:
            _fail(
                ui,
                "未指定输入。给出文件/目录路径，或用管道传入日志（如 cat app.log | logspecter scan -）",
            )
            return

    try:
        sources = ingest.resolve_inputs(raw_paths, recursive=recursive, follow_all=all_files)
    except FileNotFoundError as exc:
        _fail(ui, str(exc))
        return
    if not sources:
        _fail(ui, "输入路径下没有匹配到任何文件（可尝试 --all-files）")
        return

    severity_floor = (
        None if min_severity in (None, FailOn.NONE) else Severity.parse(min_severity.value)  # type: ignore[union-attr]
    )
    plugin_rules = []
    if registry is not None:
        try:
            plugin_rules = registry.collect_rules()
        except PluginLoadError as exc:
            _fail(ui, str(exc))
            return

    ruleset = _build_ruleset(
        ui,
        rule_paths=list(rule_paths or []),
        builtin=builtin_rules,
        include=list(include_rule or []),
        exclude=list(exclude_rule or []),
        enable=list(enable_rule or []),
        packs=list(pack or []),
        tags=list(tag or []),
        min_severity=severity_floor,
        aggressive=aggressive,
        min_entropy=min_entropy,
        extra_rules=plugin_rules,
    )

    loaded_baseline: Baseline | None = None
    if baseline_path:
        try:
            loaded_baseline = Baseline.load(baseline_path)
        except BaselineError as exc:
            _fail(ui, str(exc))
            return

    options = ScanOptions(
        structured=structured,
        nested_json=nested_json,
        max_line_bytes=line_limit,
        min_confidence=min_confidence,
        decode_base64=decode_base64,
    )
    config = engine.ScanConfig(
        ruleset=ruleset,
        options=options,
        chunk_size=chunk_bytes,
        reader=reader.value,
        plugin_paths=loaded_plugin_paths,
    )

    if not quiet:
        ui.print(
            f"[dim]LogSpecter v{__version__} · {len(ruleset.enabled_rules())} 条规则 · "
            f"JSON 后端 {JSON_BACKEND} · 分块 {format_bytes(chunk_bytes)}[/]"
        )

    show_progress = progress_bar and not quiet and ui.is_terminal
    result = _run_scan(ui, sources, config, workers, show_progress, registry=registry)
    if registry is not None and registry.errors:
        result.errors.extend(registry.errors)

    if loaded_baseline is not None:
        result.groups, suppressed = loaded_baseline.apply(result.groups)
        result.stats.suppressed_by_baseline = suppressed

    if write_baseline:
        try:
            written = Baseline.from_groups(
                result.groups, note=f"generated by logspecter {__version__}"
            ).save(write_baseline)
        except OSError as exc:
            _fail(ui, f"基线写入失败: {exc}")
            return
        if not quiet:
            ui.print(f"[green]已写入基线[/] {written}（{len(result.groups)} 条指纹）")

    # ---- 输出 ----
    if fmt_normalized == OutputFormat.TABLE.value:
        if output is None:
            target = out_console
        else:
            # 写文件时固定宽度并录制，避免受终端宽度影响。
            target = Console(record=True, width=150, highlight=False, file=_NullWriter())
        report.render_report(
            target,
            result,
            show_secrets=show_secrets,
            verbose=verbose,
            show_summary=not quiet,
        )
        if stats:
            report.render_stats(target, result)
        if output is not None:
            _write_output(ui, output, target.export_text())
    else:
        payload = report.export(
            result, fmt_normalized, include_secret=show_secrets, registry=registry
        )
        if output is None:
            sys.stdout.write(payload if payload.endswith("\n") else payload + "\n")
        else:
            _write_output(ui, output, payload)
        if stats and not quiet:
            report.render_stats(ui, result)

    if result.errors and not quiet:
        ui.print(f"[yellow]注意[/] 扫描过程中有 {len(result.errors)} 个块出错，详见报告。")

    raise typer.Exit(_exit_code(result, fail_on))


def _run_scan(
    ui: Console,
    sources: list[str],
    config: engine.ScanConfig,
    workers: int | None,
    show_progress: bool,
    *,
    registry: PluginRegistry | None = None,
) -> engine.ScanResult:
    if not show_progress:
        return engine.scan(sources, config, workers=workers, registry=registry)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TransferSpeedColumn(),
        TimeElapsedColumn(),
        console=ui,
        transient=True,
    ) as progress:
        task = progress.add_task("扫描中", total=None)

        def on_progress(done: int, total: int | None, source: str) -> None:
            progress.update(
                task,
                completed=done,
                total=total,
                description=f"扫描 {Path(source).name if source != '-' else 'stdin'}",
            )

        return engine.scan(
            sources, config, workers=workers, progress=on_progress, registry=registry
        )


class _NullWriter:
    """吞掉输出的假文件对象：Rich 只需要 record 缓冲，不需要真正写到某处。"""

    encoding = "utf-8"

    def write(self, _text: str) -> int:
        return 0

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False


def _write_output(ui: Console, output: str, payload: str) -> None:
    try:
        path = Path(output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
    except OSError as exc:
        _fail(ui, f"报告写入失败: {exc}")
        return
    ui.print(f"[green]报告已写入[/] {path}")


def _exit_code(result: engine.ScanResult, fail_on: FailOn) -> int:
    if fail_on is FailOn.NONE:
        return EXIT_OK
    threshold = Severity.parse(fail_on.value)
    for group in result.groups:
        if group.representative.severity.rank <= threshold.rank:
            return EXIT_FINDINGS
    return EXIT_OK


# --------------------------------------------------------------------------------------
# redact
# --------------------------------------------------------------------------------------


@app.command(
    help="将日志中的敏感凭据脱敏并写入输出目录（支持文件、目录、gzip/bz2/xz 压缩包与标准输入）。"
)
def redact(
    paths: list[str] | None = typer.Argument(
        None,
        metavar="INPUT...",
        help="待脱敏的日志文件、目录或压缩包；传 - 从标准输入读取。压缩输入解压后输出明文。",
    ),
    output_dir: Path = typer.Option(
        ...,
        "--output-dir",
        "-o",
        help="脱敏后文件的输出目录。",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="允许覆盖输出目录中已存在的同名文件（仍拒绝直接覆盖输入源文件）。",
    ),
    rule_paths: list[str] | None = typer.Option(
        None, "--rules", "-r", help="附加 YAML 规则文件或目录（可重复，同 id 覆盖内置规则）。"
    ),
    builtin_rules: bool = typer.Option(
        True, "--builtin-rules/--no-builtin-rules", help="是否加载内置规则包。"
    ),
    include_rule: list[str] | None = typer.Option(
        None, "--include-rule", help="仅启用这些规则（支持 id / pack:名 / tag:名 / 通配符）。"
    ),
    exclude_rule: list[str] | None = typer.Option(None, "--exclude-rule", help="排除这些规则。"),
    enable_rule: list[str] | None = typer.Option(
        None, "--enable-rule", help="额外启用默认关闭的规则。"
    ),
    pack: list[str] | None = typer.Option(None, "--pack", help="仅使用指定规则包。"),
    tag: list[str] | None = typer.Option(None, "--tag", help="仅使用带指定标签的规则。"),
    aggressive: bool = typer.Option(
        False, "--aggressive", help="启用全部规则（含默认关闭的纯高熵规则），召回优先。"
    ),
    min_severity: FailOn | None = typer.Option(
        None, "--min-severity", help="只加载不低于该等级的规则。"
    ),
    min_entropy: float | None = typer.Option(
        None, "--min-entropy", help="全局覆盖香农熵门限（bit/char），仅影响启用熵校验的规则。"
    ),
    min_confidence: float = typer.Option(
        0.0, "--min-confidence", min=0.0, max=1.0, help="丢弃低于该置信度的命中。"
    ),
    workers: int | None = typer.Option(
        None, "--workers", "-j", help=f"并发进程数（默认自动，本机 {cpu_count()} 核）；1 为单进程。"
    ),
    chunk_size: str = typer.Option(
        "4MB", "--chunk-size", help="分块大小，决定内存上界与并行粒度（如 8MB / 512k）。"
    ),
    reader: ReaderMode = typer.Option(
        ReaderMode.MMAP, "--reader", help="可 seek 文件的读取方式：mmap 或 buffered。"
    ),
    structured: bool = typer.Option(
        True,
        "--structured/--no-structured",
        help="是否启用云原生 Schema 感知（JSON 路径 + 上下文）。",
    ),
    nested_json: bool = typer.Option(
        True, "--nested-json/--no-nested-json", help="是否递归解析内嵌的 JSON 字符串。"
    ),
    max_line_bytes: str = typer.Option("256k", "--max-line-bytes", help="单行扫描字节上限。"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="不打印进度信息。"),
    progress_bar: bool = typer.Option(True, "--progress/--no-progress", help="是否显示进度条。"),
    recursive: bool = typer.Option(True, "--recursive/--no-recursive", help="目录是否递归遍历。"),
    all_files: bool = typer.Option(
        False, "--all-files", help="遍历目录时纳入所有文件（默认只看常见日志后缀）。"
    ),
) -> None:
    console = Console(highlight=False)

    try:
        chunk_bytes = parse_size(chunk_size)
        line_limit = parse_size(max_line_bytes)
    except ValueError as exc:
        _fail(console, str(exc))
        return

    raw_paths = list(paths or [])
    if not raw_paths:
        _fail(
            console,
            "未指定输入（no input given）；传文件/目录，或用 - 从标准输入读取",
        )
        return

    try:
        sources = ingest.resolve_inputs(raw_paths, recursive=recursive, follow_all=all_files)
    except FileNotFoundError as exc:
        _fail(console, str(exc))
        return
    if not sources:
        _fail(console, "输入路径下没有匹配到任何文件（可尝试 --all-files）")
        return

    # 标准输入只能读一次：先落盘成临时文件，后面扫描与脱敏都从它读，
    # 否则扫描阶段会把 stdin 消费干净，脱敏阶段只能拿到空流。
    stdin_spool: Path | None = None
    if ingest.STDIN_SENTINEL in sources:
        try:
            fd, spool_name = tempfile.mkstemp(prefix="logspecter-stdin-", suffix=".log")
            os.close(fd)
            stdin_spool = Path(spool_name)
            buffer = getattr(sys.stdin, "buffer", None) or sys.stdin
            with open(stdin_spool, "wb") as spool_handle:
                shutil.copyfileobj(buffer, spool_handle)
        except OSError as exc:
            _fail(console, f"无法缓存标准输入: {exc}")
            return
        sources = [str(stdin_spool) if s == ingest.STDIN_SENTINEL else s for s in sources]
        # 无论后续在哪条分支返回，临时文件都要清掉
        import atexit

        def _drop_spool() -> None:
            with contextlib.suppress(OSError):
                stdin_spool.unlink()  # type: ignore[union-attr]

        atexit.register(_drop_spool)

    out_dir = Path(output_dir).expanduser()
    if out_dir.exists() and not out_dir.is_dir():
        _fail(console, f"输出路径不是目录 (output-dir is not a directory): {out_dir}")
        return

    input_resolved = {Path(src).expanduser().resolve() for src in sources}
    planned_targets: set[Path] = set()
    plan: list[tuple[str, Path]] = []

    for src in sources:
        # 压缩输入解压后输出明文，文件名去掉 .gz/.bz2/.xz；stdin 统一记为 stdin.log
        if stdin_spool is not None and Path(src) == stdin_spool:
            dest_name = "stdin.log"
        else:
            dest_name = redact_mod.redacted_output_name(src)
        dest_path = out_dir / dest_name
        dest_resolved = dest_path.resolve()
        if dest_resolved in input_resolved:
            _fail(
                console,
                f"拒绝覆盖输入源文件 (refusing to overwrite input file): {dest_path}",
            )
            return
        if dest_resolved in planned_targets:
            _fail(
                console,
                f"多个输入文件映射到同一输出文件名 (output filename collision): {dest_path}",
            )
            return
        if dest_path.exists() and not force:
            _fail(
                console,
                f"输出文件已存在，请加 --force 覆盖 (output file already exists; use --force to overwrite): {dest_path}",
            )
            return
        planned_targets.add(dest_resolved)
        plan.append((src, dest_path))

    severity_floor = (
        None if min_severity in (None, FailOn.NONE) else Severity.parse(min_severity.value)  # type: ignore[union-attr]
    )
    ruleset = _build_ruleset(
        console,
        rule_paths=list(rule_paths or []),
        builtin=builtin_rules,
        include=list(include_rule or []),
        exclude=list(exclude_rule or []),
        enable=list(enable_rule or []),
        packs=list(pack or []),
        tags=list(tag or []),
        min_severity=severity_floor,
        aggressive=aggressive,
        min_entropy=min_entropy,
    )

    options = ScanOptions(
        structured=structured,
        nested_json=nested_json,
        max_line_bytes=line_limit,
        min_confidence=min_confidence,
    )
    config = engine.ScanConfig(
        ruleset=ruleset,
        options=options,
        chunk_size=chunk_bytes,
        reader=reader.value,
    )

    show_progress = progress_bar and not quiet and console.is_terminal
    result = _run_scan(console, sources, config, workers, show_progress)

    secrets_by_source: dict[str, set[str]] = {src: set() for src in sources}
    for group in result.groups:
        secret = group.representative.secret
        if not secret:
            continue
        for src in group.sources:
            if src in secrets_by_source:
                secrets_by_source[src].add(secret)

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _fail(console, f"无法创建输出目录: {exc}")
        return

    total_replacements = 0
    for src, dest_path in plan:
        try:
            count = redact_mod.redact_source(src, dest_path, secrets_by_source.get(src, set()))
        except OSError as exc:
            _fail(console, f"写入脱敏文件失败 ({dest_path}): {exc}")
            return
        total_replacements += count
        console.print(f"  {escape(str(dest_path))} — 替换 {count} 处 ({count} replacements)")

    console.print(
        f"[green]脱敏完成[/] 已写入 {len(plan)} 个文件，共替换 {total_replacements} 处 "
        f"({len(plan)} files written, {total_replacements} replacements)"
    )


# --------------------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------------------


@rules_app.command("list", help="列出规则库中的全部规则。")
def rules_list(
    rule_paths: list[str] | None = typer.Option(None, "--rules", "-r", help="附加规则文件或目录。"),
    builtin_rules: bool = typer.Option(True, "--builtin-rules/--no-builtin-rules"),
    pack: list[str] | None = typer.Option(None, "--pack", help="只看指定规则包。"),
    tag: list[str] | None = typer.Option(
        None, "--tag", help="只看带指定标签的规则（可重复，匹配任一标签）。"
    ),
    show_pattern: bool = typer.Option(False, "--show-pattern", help="同时显示正则源串。"),
) -> None:
    console = Console(highlight=False)
    try:
        ruleset = load_ruleset(list(rule_paths or []), include_builtin=builtin_rules)
    except RuleSyntaxError as exc:
        _fail(console, str(exc))
        return
    if pack or tag:
        ruleset = ruleset.select(packs=list(pack or []), tags=list(tag or []))
    report.render_rules_table(console, ruleset, show_pattern=show_pattern)


@rules_app.command("show", help="显示单条规则的完整定义与字面量预筛条件。")
def rules_show(
    rule_id: str = typer.Argument(..., help="规则 id。"),
    rule_paths: list[str] | None = typer.Option(None, "--rules", "-r"),
) -> None:
    from logspecter.prefilter import LiteralPrefilter

    console = Console(highlight=False)
    try:
        ruleset = load_ruleset(list(rule_paths or []))
    except RuleSyntaxError as exc:
        _fail(console, str(exc))
        return

    rule = next((r for r in ruleset if r.id == rule_id), None)
    if rule is None:
        _fail(console, f"未找到规则 {rule_id!r}（用 logspecter rules list 查看全部）")
        return

    # 与扫描器保持一致：require_keyword 规则的关键词也算合法预筛条件。
    prefilter = LiteralPrefilter.build(
        rule.pattern,
        ignore_case=rule.ignore_case,
        extra_group=rule.keywords if rule.require_keyword else (),
    )
    gate = rule.entropy
    # 规则字段（尤其是正则里的 [abc] 字符类）必须转义，否则会被 Rich 当成 markup 标签吞掉。
    console.print(f"[bold cyan]{escape(rule.id)}[/] — {escape(rule.name)}")
    console.print(f"  包        {escape(rule.pack)}")
    console.print(f"  等级/置信 {rule.severity.value} / {rule.confidence.value}")
    console.print(f"  状态      {'启用' if rule.enabled else '默认关闭'}")
    console.print(f"  正则      {escape(rule.pattern)}")
    console.print(f"  捕获组    {rule.capture}")
    if rule.exclude_pattern:
        console.print(f"  排除      {escape(rule.exclude_pattern)}")
    if rule.keywords:
        need = "必须" if rule.require_keyword else "可选"
        console.print(
            f"  关键词    {escape(', '.join(rule.keywords))}（{need}，窗口 ±{rule.keyword_window}）"
        )
    if rule.json_keys:
        console.print(f"  JSON 键   {escape(', '.join(rule.json_keys))}")
    if gate.enabled:
        console.print(
            f"  熵门限    H≥{gate.min_entropy} 归一化≥{gate.min_normalized} "
            f"长度 {gate.min_length}~{gate.max_length} "
            f"字符集覆盖率≥{gate.min_charset_coverage}"
        )
        console.print(
            f"            拒绝: 占位符={gate.reject_placeholders} "
            f"编码文本={gate.reject_encoded_text} UUID={gate.reject_uuid} "
            f"语言相似度>{gate.max_word_likeness}"
        )
    else:
        console.print("  熵门限    结构性规则，跳过熵校验（仅保留占位符过滤）")
    console.print(f"  预筛      {escape(prefilter.describe())}")
    if rule.tags:
        console.print(f"  标签      {escape(', '.join(rule.tags))}")
    if rule.description:
        console.print(f"  说明      {escape(rule.description)}")
    for ref in rule.references:
        console.print(f"  参考      {escape(ref)}")


@rules_app.command("validate", help="校验自定义规则文件是否合法，并检查预筛与 ReDoS 安全性。")
def rules_validate(
    rule_paths: list[str] = typer.Argument(..., help="待校验的 YAML 文件或目录。"),
    builtin_rules: bool = typer.Option(
        False, "--builtin-rules/--no-builtin-rules", help="是否一并加载内置规则。"
    ),
    strict_redos: bool = typer.Option(
        False, "--strict-redos", help="存在高回溯风险 ReDoS 正则时以退出码 1 失败。"
    ),
) -> None:
    console = Console(highlight=False)
    try:
        ruleset = load_ruleset(list(rule_paths), include_builtin=builtin_rules)
    except RuleSyntaxError as exc:
        _fail(console, str(exc))
        return

    flagged_redos = redos.audit_rules(ruleset)
    console.print(
        f"[green]语法通过[/] 共 {len(ruleset)} 条规则，启用 {len(ruleset.enabled_rules())} 条"
        + (
            f"，[yellow]ReDoS 告警 {len(flagged_redos)} 条[/]"
            if flagged_redos
            else "，ReDoS 审计通过"
        )
    )
    for rule in ruleset:
        from logspecter.prefilter import LiteralPrefilter

        prefilter = LiteralPrefilter.build(
            rule.pattern,
            ignore_case=rule.ignore_case,
            extra_group=rule.keywords if rule.require_keyword else (),
        )
        marker = (
            escape(prefilter.describe())
            if prefilter.active
            else "[yellow]全量扫描（每行都会执行正则）[/]"
        )
        console.print(f"  {rule.id:44s} {marker}")
        if rule.id in flagged_redos:
            rep = flagged_redos[rule.id]
            console.print(
                f"    [red]ReDoS risk={rep.risk_score}[/] {escape('; '.join(rep.issues))}"
            )

    if strict_redos and flagged_redos:
        raise typer.Exit(EXIT_FINDINGS)


# --------------------------------------------------------------------------------------
# plugins
# --------------------------------------------------------------------------------------


@plugins_app.command("list", help="列出已发现与加载的插件。")
def plugins_list(
    plugin_paths: list[str] | None = typer.Option(
        None, "--plugin", help="附加本地 Python 插件文件（可重复）。"
    ),
) -> None:
    console = Console(highlight=False)
    registry = PluginRegistry(strict=False)
    registry.load_entrypoints()
    for p_path in plugin_paths or []:
        try:
            registry.load_file(p_path)
        except PluginLoadError as exc:
            _fail(console, str(exc))
            return

    rows = registry.describe()
    if not rows:
        console.print("未加载任何插件（可通过 --plugin <file.py> 或 entry_points 接入）。")
        return
    for row in rows:
        kinds = ", ".join(row["kinds"])
        console.print(
            f"  [bold]{escape(row['name'])}[/] v{escape(row['version'])} "
            f"[dim](api v{row['api_version']})[/]  [{escape(kinds)}]  {escape(row['description'])}"
        )


@plugins_app.command("check", help="严格校验插件协议、API 版本及所提供规则的 ReDoS 安全性。")
def plugins_check(
    plugin_paths: list[str] | None = typer.Option(
        None, "--plugin", help="待校验的本地 Python 插件文件（可重复）。"
    ),
    strict_redos: bool = typer.Option(
        True, "--strict-redos/--no-strict-redos", help="对插件提供的规则执行 ReDoS 静态审计。"
    ),
) -> None:
    console = Console(highlight=False)
    registry = PluginRegistry(strict=True)
    try:
        registry.load_entrypoints()
        for p_path in plugin_paths or []:
            registry.load_file(p_path)
        plugin_rules = registry.collect_rules()
    except PluginLoadError as exc:
        _fail(console, str(exc))
        return

    flagged = redos.audit_rules(plugin_rules) if strict_redos else {}
    console.print(
        f"[green]插件契约通过[/] 共 {len(registry.describe())} 个插件，提供 {len(plugin_rules)} 条规则"
    )
    if flagged:
        for rid, rep in flagged.items():
            console.print(
                f"  [red]ReDoS[/] {escape(rid)} (risk={rep.risk_score}): {escape('; '.join(rep.issues))}"
            )
        raise typer.Exit(EXIT_FINDINGS)


# --------------------------------------------------------------------------------------
# query (SpecterQL)
# --------------------------------------------------------------------------------------


@app.command(help="使用 SpecterQL 查询扫描结果或结构化日志。")
def query(
    expression: str = typer.Argument(
        ...,
        help='SpecterQL 查询语句，如: FIND findings WHERE severity >= "high" | LIMIT 20',
    ),
    paths: list[str] | None = typer.Argument(
        None,
        metavar="[PATHS]...",
        help="待实时扫描并查询的日志路径；若传入 --input 则可省略。",
    ),
    input_json: str | None = typer.Option(
        None,
        "--input",
        "-i",
        help="离线查询已导出的 JSON 报告文件（logspecter scan -f json 输出）。",
    ),
    output_format: str = typer.Option(
        "json", "--format", "-f", help="查询输出格式：json 或 table。"
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", help="查询结果写入文件；省略则写标准输出。"
    ),
    workers: int | None = typer.Option(
        None, "--workers", "-j", help="实时扫描并发进程数（1 为单进程）。"
    ),
    rule_paths: list[str] | None = typer.Option(
        None, "--rules", "-r", help="附加 YAML 规则文件或目录。"
    ),
    builtin_rules: bool = typer.Option(
        True, "--builtin-rules/--no-builtin-rules", help="是否加载内置规则包。"
    ),
) -> None:
    import json

    from rich.table import Table

    from logspecter import cloud, structured
    from logspecter.specterql import SpecterQLError, evaluate, parse

    fmt = output_format.strip().lower()
    if fmt not in ("json", "table"):
        _fail(
            Console(stderr=True, highlight=False),
            f"不支持的查询输出格式 {output_format!r}，可选: json, table",
        )
        return

    ui = Console(stderr=(output is None and fmt == "json"), highlight=False)
    try:
        ast = parse(expression)
    except SpecterQLError as exc:
        _fail(ui, str(exc))
        return

    records: list[object] = []
    if input_json is not None:
        try:
            raw = json.loads(Path(input_json).expanduser().read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _fail(ui, f"无法读取 JSON 输入 {input_json}: {exc}")
            return
        if isinstance(raw, list):
            records = raw
        elif isinstance(raw, dict):
            if ast.source == "events" and isinstance(raw.get("events"), list):
                records = raw["events"]
            elif isinstance(raw.get("findings"), list):
                records = raw["findings"]
            else:
                records = [raw]
        else:
            _fail(ui, "JSON 输入必须是对象或数组")
            return
    else:
        raw_paths = list(paths or [])
        if not raw_paths:
            _fail(ui, "请提供待扫描日志路径，或使用 --input 指定 JSON 报告")
            return
        try:
            sources = ingest.resolve_inputs(raw_paths)
        except FileNotFoundError as exc:
            _fail(ui, str(exc))
            return

        if ast.source == "events":
            for src in sources:
                handle = ingest.open_binary(src)
                try:
                    for raw_line in handle:
                        parsed = structured.try_parse(raw_line)
                        if isinstance(parsed, dict):
                            ctx = cloud.extract_context(parsed)
                            rec = dict(parsed)
                            rec["cloud"] = ctx
                            rec["source"] = src
                            records.append(rec)
                finally:
                    handle.close()
        else:
            ruleset = _build_ruleset(
                ui,
                rule_paths=list(rule_paths or []),
                builtin=builtin_rules,
                include=[],
                exclude=[],
                enable=[],
                packs=[],
                tags=[],
                min_severity=None,
                aggressive=False,
                min_entropy=None,
            )
            cfg = engine.ScanConfig(ruleset=ruleset, options=ScanOptions())
            scan_res = engine.scan(sources, cfg, workers=workers)
            records = list(scan_res.groups)

    try:
        blast_hook = None
        if input_json is None and raw_paths:
            from logspecter.blast_radius import load_audit_events, make_specterql_blast_hook
            from logspecter.specterql.ast_nodes import BlastRadiusStage

            if any(isinstance(s, BlastRadiusStage) for s in ast.stages):
                blast_hook = make_specterql_blast_hook(load_audit_events(sources))
        rows = evaluate(ast, records, blast_radius_hook=blast_hook)
    except SpecterQLError as exc:
        _fail(ui, str(exc))
        return

    if fmt == "json":
        payload = json.dumps(
            {"query": expression, "count": len(rows), "results": rows},
            indent=2,
            ensure_ascii=False,
        )
        if output is None:
            sys.stdout.write(payload + "\n")
        else:
            _write_output(ui, output, payload)
        return

    out_console = (
        Console(highlight=False)
        if output is None
        else Console(record=True, width=140, highlight=False, file=_NullWriter())
    )
    if not rows:
        out_console.print("0 rows matched.")
    else:
        columns = list(dict.fromkeys(k for r in rows for k in r))
        table = Table(show_header=True)
        for col in columns:
            table.add_column(str(col))
        for r in rows:
            table.add_row(*[str(r.get(c, "")) for c in columns])
        out_console.print(table)
    if output is not None:
        _write_output(ui, output, out_console.export_text())


# --------------------------------------------------------------------------------------
# blast-radius
# --------------------------------------------------------------------------------------


def _parse_window_seconds(raw: str) -> int:
    text = raw.strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if len(text) >= 2 and text[-1] in units and text[:-1].isdigit():
        val = int(text[:-1]) * units[text[-1]]
        if val > 0:
            return val
    if text.isdigit() and int(text) > 0:
        return int(text)
    raise ValueError(f"无法解析时间窗 {raw!r}，示例: 30m / 24h / 7d")


@app.command(
    "blast-radius", help="跨日志关联 CloudTrail / K8s Audit，推演泄露凭据的爆炸半径与风险分级。"
)
def blast_radius_cmd(
    paths: list[str] = typer.Argument(
        ...,
        metavar="PATHS...",
        help="包含泄露日志与云审计日志（CloudTrail / K8s Audit）的文件或目录。",
    ),
    window: str = typer.Option(
        "24h", "--window", "-w", help="泄露后关联时间窗（如 30m / 24h / 7d）。"
    ),
    output_format: str = typer.Option(
        "json", "--format", "-f", help="输出格式：json / md / sarif。"
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", help="报告输出路径；省略则写 stdout。"
    ),
    workers: int | None = typer.Option(None, "--workers", "-j", help="并发进程数（1 为单进程）。"),
    rule_paths: list[str] | None = typer.Option(None, "--rules", "-r", help="附加 YAML 规则。"),
    builtin_rules: bool = typer.Option(True, "--builtin-rules/--no-builtin-rules"),
) -> None:
    from logspecter.blast_radius import (
        analyze_blast_radius,
        load_audit_events,
    )
    from logspecter.blast_radius import (
        to_json as blast_to_json,
    )
    from logspecter.blast_radius import (
        to_markdown as blast_to_markdown,
    )

    ui = Console(stderr=(output is None), highlight=False)
    fmt = output_format.strip().lower()
    if fmt not in ("json", "md", "markdown", "sarif"):
        _fail(ui, f"不支持的爆炸半径输出格式 {output_format!r}，可选: json, md, sarif")
        return

    try:
        window_seconds = _parse_window_seconds(window)
        sources = ingest.resolve_inputs(list(paths))
    except (ValueError, FileNotFoundError) as exc:
        _fail(ui, str(exc))
        return

    if not sources:
        _fail(ui, "未匹配到任何日志文件")
        return

    ruleset = _build_ruleset(
        ui,
        rule_paths=list(rule_paths or []),
        builtin=builtin_rules,
        include=[],
        exclude=[],
        enable=[],
        packs=[],
        tags=[],
        min_severity=None,
        aggressive=False,
        min_entropy=None,
    )
    cfg = engine.ScanConfig(ruleset=ruleset, options=ScanOptions())
    scan_res = engine.scan(sources, cfg, workers=workers)
    audit_events = load_audit_events(sources)
    blast_rep = analyze_blast_radius(scan_res.groups, audit_events, window_seconds=window_seconds)

    if fmt == "json":
        payload = blast_to_json(blast_rep)
    elif fmt in ("md", "markdown"):
        payload = blast_to_markdown(blast_rep)
    else:
        payload = report.to_sarif(scan_res, blast_report=blast_rep)

    if output is None:
        sys.stdout.write(payload if payload.endswith("\n") else payload + "\n")
    else:
        _write_output(ui, output, payload)


# --------------------------------------------------------------------------------------
# mcp (stdio MCP Server for AI Coding Agents)
# --------------------------------------------------------------------------------------


@app.command(
    "mcp", help="启动零依赖 stdio MCP Server（供 Claude Code / Cursor / Antigravity 调用）。"
)
def mcp_cmd(
    enable_platform_tools: bool = typer.Option(
        False,
        "--enable-platform-tools",
        help="显式启用可选的 Critic 证据复核与 EngagementPolicy Scope 校验工具。",
    ),
) -> None:
    from logspecter.mcp_server import serve_stdio

    serve_stdio(enable_platform_tools=enable_platform_tools or None)


# --------------------------------------------------------------------------------------
# selftest / benchmark
# --------------------------------------------------------------------------------------


@app.command(help="内置自检：验证检出能力（正样本）与降噪能力（负样本）。")
def selftest(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="显示每个样本的判定明细。"),
) -> None:
    from logspecter.samples import NEGATIVE_SAMPLES, POSITIVE_SAMPLES
    from logspecter.scanner import Scanner

    console = Console(highlight=False)
    # 自检启用**全部**规则（含默认关闭的高噪声规则）：正样本用来验证召回，
    # 负样本用来验证「即使在最激进的配置下也不误报」。
    scanner = Scanner(load_ruleset().select(enable_all=True), ScanOptions())

    missed: list[str] = []
    false_positives: list[str] = []

    for index, (expected_rule, payload) in enumerate(POSITIVE_SAMPLES, start=1):
        hits = scanner.scan_line(
            payload.encode(), source="<selftest>", local_line=index, byte_offset=0
        )
        matched = {h.rule_id for h in hits}
        also = {
            evidence.split(":", 1)[1]
            for h in hits
            for evidence in h.evidence
            if evidence.startswith("also-matched:")
        }
        if expected_rule not in (matched | also):
            missed.append(f"{expected_rule}: {payload[:90]}")
        elif verbose:
            console.print(f"[green]✓[/] {expected_rule}")

    for index, payload in enumerate(NEGATIVE_SAMPLES, start=1):
        hits = scanner.scan_line(
            payload.encode(), source="<selftest>", local_line=index, byte_offset=0
        )
        if hits:
            false_positives.append(f"{hits[0].rule_id}: {payload[:90]}")
        elif verbose:
            console.print(f"[green]✓[/] 负样本已抑制: {payload[:60]}")

    total_positive = len(POSITIVE_SAMPLES)
    total_negative = len(NEGATIVE_SAMPLES)
    console.print()
    console.print(
        f"检出率 [bold]{total_positive - len(missed)}/{total_positive}[/]"
        f"  ·  负样本零误报 [bold]{total_negative - len(false_positives)}/{total_negative}[/]"
    )
    if missed:
        console.print("[red]漏报:[/]")
        for item in missed:
            console.print(f"  - {item}")
    if false_positives:
        console.print("[red]误报:[/]")
        for item in false_positives:
            console.print(f"  - {item}")

    raise typer.Exit(EXIT_OK if not missed and not false_positives else EXIT_FINDINGS)


@app.command(help="生成合成日志并压测吞吐与内存峰值。")
def benchmark(
    size: str = typer.Option("256MB", "--size", help="生成的合成日志大小（如 1GB）。"),
    workers: int | None = typer.Option(None, "--workers", "-j", help="并发进程数。"),
    chunk_size: str = typer.Option("4MB", "--chunk-size", help="分块大小。"),
    reader: ReaderMode = typer.Option(ReaderMode.MMAP, "--reader"),
    keep: str | None = typer.Option(
        None, "--keep", help="把生成的日志保留到指定路径（默认用完即删）。"
    ),
    secret_ratio: float = typer.Option(
        0.0002, "--secret-ratio", min=0.0, max=1.0, help="植入真实密钥的行比例。"
    ),
    decode_base64: bool = typer.Option(
        False,
        "--decode-base64/--no-decode-base64",
        help="压测时同时开启单层 Base64 解码扫描。",
    ),
) -> None:
    import tempfile

    from logspecter.samples import POSITIVE_SAMPLES, write_synthetic_log

    console = Console(highlight=False)
    try:
        target_bytes = parse_size(size)
        chunk_bytes = parse_size(chunk_size)
    except ValueError as exc:
        _fail(console, str(exc))
        return

    if keep:
        log_path = Path(keep).expanduser()
        log_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        # 这里刻意不用 with：需要文件在句柄关闭后继续存在，用完在 finally 里删。
        handle = tempfile.NamedTemporaryFile(  # noqa: SIM115
            prefix="logspecter-bench-", suffix=".log", delete=False
        )
        handle.close()
        log_path = Path(handle.name)

    try:
        console.print(f"[dim]生成合成日志 {format_bytes(target_bytes)} → {log_path}[/]")
        started = time.perf_counter()
        written, lines, planted = write_synthetic_log(
            log_path, target_bytes, secret_ratio=secret_ratio
        )
        console.print(
            f"[dim]生成完成: {format_bytes(written)} / {lines:,} 行 / "
            f"植入 {planted} 条真实密钥 / {time.perf_counter() - started:.1f}s[/]"
        )

        ruleset = load_ruleset()
        config = engine.ScanConfig(
            ruleset=ruleset,
            options=ScanOptions(decode_base64=decode_base64),
            chunk_size=chunk_bytes,
            reader=reader.value,
        )
        result = engine.scan([str(log_path)], config, workers=workers)

        stats = result.stats
        console.print()
        console.print(f"[bold]吞吐[/]        {stats.throughput_mb_s:.1f} MiB/s")
        console.print(f"[bold]耗时[/]        {stats.elapsed:.2f} s")
        console.print(f"[bold]行数[/]        {stats.lines:,}")
        console.print(f"[bold]进程数[/]      {stats.workers}（块 {stats.chunks} 个）")
        console.print(f"[bold]主进程峰值[/]  {format_bytes(stats.peak_rss_main)}")
        if stats.peak_rss_workers:
            worst = max(stats.peak_rss_workers.values())
            console.print(
                f"[bold]worker 峰值[/]  最高 {format_bytes(worst)} "
                f"（{len(stats.peak_rss_workers)} 个进程，合计 {format_bytes(stats.peak_rss_total)}）"
            )
        # 植入的密钥来自固定样本池，同一把密钥会被重复植入，因此「唯一凭据数」
        # 应接近样本池规模，而「总出现次数」才应接近植入行数。
        console.print(
            f"[bold]检出[/]        {len(result.groups)} 条唯一凭据 / "
            f"{result.total_occurrences} 次出现（植入 {planted} 行，样本池 {len(POSITIVE_SAMPLES)} 种）"
        )
        console.print(
            f"[bold]降噪[/]        候选 {stats.counters.regex_candidates:,} → "
            f"拦截 {stats.counters.suppressed_total:,}"
        )
    finally:
        if not keep:
            with contextlib.suppress(OSError):
                log_path.unlink()


@app.command(help="启动 LogSpecter Platform Web 控制台（Planner + Workers + 双图研判）。")
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址。"),
    port: int = typer.Option(8000, "--port", min=1, max=65535, help="监听端口。"),
    db_path: Path | None = typer.Option(
        None, "--db-path", help="SQLite 数据库文件路径（默认 ~/.logspecter/platform.db）。"
    ),
) -> None:
    console = Console(highlight=False)
    try:
        import uvicorn

        from logspecter.platform.server import create_app, resolve_platform_token
    except ImportError as exc:  # pragma: no cover
        _fail(
            console,
            f"缺少平台可选依赖（{exc}），请运行: pip install 'logspecter[platform]'",
        )
        return

    resolved_db = Path(db_path) if db_path else None
    platform_token = resolve_platform_token(resolved_db)
    app_instance = create_app(
        db_path=str(resolved_db) if resolved_db else None, token=platform_token
    )
    console.print(
        f"[bold cyan]LogSpecter Platform[/] v{__version__} listening on "
        f"[underline]http://{host}:{port}[/]"
    )
    console.print(
        f"[bold yellow]Platform token[/]: [bold]{platform_token}[/]\n"
        "  Open the URL and sign in with this token, or send "
        "[cyan]Authorization: Bearer <token>[/].\n"
        "  Override with [cyan]LOGSPECTER_PLATFORM_TOKEN[/]; the value is persisted next to "
        "the database as [cyan]<db>.token[/]."
    )
    uvicorn.run(app_instance, host=host, port=port, log_level="info")


@app.command(help="显示版本与运行环境信息。")
def version() -> None:
    console = Console(highlight=False)
    console.print(f"logspecter {__version__}")
    console.print(f"python     {sys.version.split()[0]} ({sys.platform})")
    console.print(f"json 后端  {JSON_BACKEND}")
    console.print(f"CPU 核数   {cpu_count()}")
    try:
        ruleset = load_ruleset()
        console.print(f"内置规则   {len(ruleset)} 条 / {len(ruleset.packs)} 个包")
    except RuleSyntaxError as exc:  # pragma: no cover
        console.print(f"[red]规则加载失败[/] {exc}")


@app.command(
    name="batch-recon",
    help=(
        "批量根域枚举：subfinder → dnsx（先剔除 NXDOMAIN，这是最大提速点）→ httpx "
        "→ 写入资产库（含通配 catch-all 折叠）。"
    ),
)
def batch_recon(
    domains: str = typer.Option(
        ..., "--domains", "-d", help="根域列表文件，一行一个；或逗号分隔的域名串"
    ),
    workdir: str = typer.Option("./batch-out", "--workdir", "-w", help="中间文件目录"),
    db_path: str = typer.Option("", "--db", help="平台数据库路径（给出才会导入）"),
    engagement: str = typer.Option("", "--engagement", "-e", help="导入用的 engagement id"),
    apply: bool = typer.Option(False, "--apply", help="真正写库；不加则只演练"),
    threads: int = typer.Option(150, "--threads", help="httpx 并发"),
    rate_limit: int = typer.Option(600, "--rate-limit", help="httpx 每秒请求上限"),
    timeout: int = typer.Option(6, "--timeout", help="httpx 单请求超时（秒）"),
    match_codes: str = typer.Option(
        "200,201,202,204,301,302,307,401,403,405,500",
        "--match-codes",
        help="只保留这些响应码；砍掉 404 长尾能大幅压缩输出",
    ),
    skip_subfinder: bool = typer.Option(
        False, "--skip-subfinder", help="复用已存在的 subs.txt，跳过枚举"
    ),
) -> None:
    from logspecter import batch as batch_mod

    console = Console(highlight=False)
    src = Path(domains)
    if src.is_file():
        roots = [
            line.strip()
            for line in src.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    else:
        roots = [p.strip() for p in domains.split(",") if p.strip()]
    if not roots:
        console.print("[red]没有可用的根域[/]")
        raise typer.Exit(code=2)

    resolved_db = Path(db_path) if db_path else None
    if resolved_db is not None and not engagement:
        console.print("[yellow]给了 --db 但没有 --engagement，将只采集不导入[/]")

    result = batch_mod.run_batch(
        roots,
        Path(workdir),
        db_path=resolved_db,
        engagement_id=engagement,
        apply=apply,
        threads=threads,
        rate_limit=rate_limit,
        timeout=timeout,
        match_codes=match_codes,
        skip_subfinder=skip_subfinder,
    )
    console.print(
        f"[green]完成[/] roots={result['roots']} subs={result['subdomains']} "
        f"resolvable={result['resolvable']} live={result['live']}"
    )
    console.print(f"中间文件: {result['workdir']}")


def main() -> None:
    """控制台入口。"""
    # Windows 传统控制台（cp936/cp1252/cp437 等）无法编码中文帮助文本与部分符号，
    # Rich 会抛 UnicodeEncodeError 并以退出码 1 结束。统一把标准流切到 UTF-8 并容错，
    # 使 --help 与含中文的输出在任何代码页下都能正常显示。
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.reconfigure(encoding="utf-8", errors="replace")
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
