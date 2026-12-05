# 核验记录 — 三个待确认项的实测结果

对象：LogSpecter 工作树 `C:\Users\17628\.gemini\antigravity\scratch\logspecter`
时间：2026-12-05 下午（America/New_York）

---

## 1. 回归用例数：553，不是 529，也不是 551

| 观测 | 值 |
|---|---|
| `pytest --collect-only`（按文件累加） | **553** |
| 全量运行（非静默模式最后一行） | `553 passed in 32.40s` |
| full run #1 | 553 passed |
| full run #2 | **1 failed, 552 passed in 54.02s** |
| full run #3 / #4 | 553 passed / 553 passed |

**我上一轮报的 529 是错的。** 原因：`pyproject.toml` 的 `[tool.pytest.ini_options] addopts = "-q --strict-markers"`，
我又额外传了一个 `-q`，等价于 `-qq`，pytest 在 `-qq` 下**不打印 `N passed` 汇总行**，
输出只剩进度点。我没有 `--collect-only`、也没有数点数，就直接写了一个 529 —— 属于未测量的断言，已修正。

551 这个数字在本工作树复现不出来（两次独立全量都是 553），差异可能来自你那边少收集了两个文件或早一个提交。

### flaky：`tests/test_write_approval_ui.py::test_pending_write_approval_execute_endpoint`

- 4 次全量里失败 1 次（`run_final2`），当时用 `--tb=no` 跑的，**断言内容没留**；
- 单独跑该文件 5/5 通过（各 ~1.7s）；
- 失败路径与本轮两个补丁无交集：该用例打的是 `127.0.0.1`，`host_in_scope()` 对 localhost 永久放行，
  scope 闸门不会触发；tempdir 补丁只作用于 CLI 子进程，用例里没有子进程。
- 定性：**全量负载下的偶发失败**，用例自身起 `ThreadingHTTPServer` 做真实回环请求、
  且 `_Handler.hits` 是类级共享状态，缺少重试/隔离。建议后续单独开 issue 收紧（重试或 `tmp_path` 内 server 隔离）。

---

## 2. `src/logspecter/platform/` 纳管前审计

```
git status --untracked-files=all -- src/logspecter/platform/
→ 46 个文件：37 × .py / 4 × .json / 3 × .js / 1 × .html
  无 .db 无 .sqlite 无 __pycache__/ 无 .pyc 无 .log 无本地配置
  4 个 json = profiles/{custom,dhs_vdp,nasa_vdp}.json + tools_ext/toolchain.config.json（都是源码）
  3 个 js + 1 html = static/ 里的 vendor 前端资源（marked/purify/highlight + index.html）
```

`.gitignore` 已先补齐运行态忽略项（`artifacts/ helmd-cases/ extracted_sources/ .tooltmp/ *.db* *.sqlite
pytest_*.txt run_*.txt flaky_run_*.txt collect.txt`），再执行提交。

两条提交（已落地，可分别 revert）：

```
7c85de3  chore(platform): import the platform toolchain and UI as-is
         46 files changed, 30209 insertions          ← 基线，与修复前的树一致
1ee3d78  fix(platform): enforce engagement scope in BaseTool.execute; give host tools a writable temp root
         scripts/vdp_hunt.py | 464 +++
         tools.py            |  35 +-
         _config.py          |  65 +
         asset_discover.py   |  13 +-
         param_probe.py      |   5 +-
         5 files changed, 572 insertions(+), 10 deletions(-)
```

基线是怎么做出来的：先把修好的 4 个文件快照到 `artifacts/_fix_snapshot/`，用脚本把三处补丁**逐条反向**
还原（脚本见 `artifacts/_fix_snapshot/revert.py`，每个锚点缺失都会硬失败），确认 `import` 正常、
`test_policy.py + test_platform.py` 全绿后提交基线，再把快照复制回来提交修复。所以 `git revert 1ee3d78`
能干净回退这两处补丁，而 `7c85de3` 只回退"入库"这件事。

仓库原先没有 git 身份，我用的是 repo-local `logspecter-agent <agent@localhost>`；要改成你自己的：

```bash
git rebase -i --root         # 或对两个 commit 分别：
git commit --amend --reset-author --no-edit
```

---

## 3. Akamai 403 归因：我上一轮的"机房出口"结论是错的

### 出口实际情况

```
egress ip : 129.21.144.127
ASN/org   : AS4385 Rochester Institute of Technology (US, NY, Rochester)
hostname  : jeffy01.device.rit.edu
```
是校园网，不是云/机房 ASN。所以"换非数据中心出口"这条建议从前提上就不成立。

### 指纹差分（同一 IP、同一 URL、只换客户端栈）

| 客户端 | TLS 栈 | 结果 |
|---|---|---|
| httpx（+完整 Chrome 头集 / scanner UA） | OpenSSL | **403** AkamaiGHost，Reference `#18.5278ce17` |
| urllib.request | OpenSSL | **403** |
| `Invoke-WebRequest`（PowerShell 5.1） | .NET / Schannel | **200**（tsa 94,066 B；cbp 97,402 B） |
| `curl.exe` | Schannel | **200** |

同一台机器、同一个出口 IP、相邻几分钟内。改 UA/头集（含 `sec-ch-ua`、`sec-fetch-*`、Chrome 全套）
对 OpenSSL 栈**完全没有区别**，403 响应体字节数与 Reference 号都相同 → 排除了 Header/UA 规则。
剩下唯一自洽的解释：**Akamai Bot Manager 在打 OpenSSL ClientHello 的指纹（JA3/JA4）**。

注：本机 venv 没有 `pip`、装不上 `h2`，所以"HTTP/2 指纹"这一维没能单独验证；但上面已经足以回答
实践问题——**换出口没用，换 TLS 栈有用**。

### 用 Schannel 重跑 `reach`：8/41 → 34/41

```
reach (curl): 41 domains, 34 live
剩余不通的 7 个：
  fema.gov        403 AkamaiGHost   （Schannel 也 403 → 真·边缘策略）
  floodsmart.gov  403 Cloudflare    （人机挑战，Schannel 也 403）
  nic.gov         TLS 握手失败：OpenSSL `SSLV3_ALERT_HANDSHAKE_FAILURE` / Schannel `SEC_E_ILLEGAL_MESSAGE`
  niem.gov / nmsc.gov / power2prevent.gov / uscg.gov   apex 与 www 均 NXDOMAIN
```

### 对工具链的含义（尚未改，下一步）

平台里的 `url_harvest` / `http_replay` / `js_api_extract` / `param_probe` 全部基于 Python `httpx`，
即 OpenSSL 栈。实测：同一条 `www.dhs.gov`，`curl.exe` 200，而

```
url_harvest(httpx)  -> status=success, total_collected=1, pages_crawled=1   （爬取被 403 挡掉，近乎空跑）
http_replay(httpx)  -> [(403, 'https://www.dhs.gov/')]
```

也就是说：**只改驱动脚本的 reach 不够**，工具链本体需要一个非 OpenSSL/可伪装指纹的传输层
（Playwright 真浏览器，或 `curl_cffi`/curl-impersonate，或直接复用系统 `curl.exe` 的 Schannel 栈）。
`scripts/vdp_hunt.py` 已加 `--transport {auto,curl,httpx}`，默认 auto（有 curl 就用 curl）。
