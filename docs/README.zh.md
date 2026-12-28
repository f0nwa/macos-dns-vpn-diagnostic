[Русский](../README.md) | [English](../README.md#english) | **中文** | [Türkçe](README.tr.md) | [Español](README.es.md) | [Deutsch](README.de.md)

<p align="center">
  <img src="../assets/readme/hero.svg" width="100%" alt="macOS DNS/VPN 诊断工具：一次运行即可采集完整网络快照，并指出域名访问究竟在哪个层级（DNS、隧道、TLS……）出现故障">
</p>

<p align="center">
  <a href="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml"><img src="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="#运行要求"><img src="https://img.shields.io/badge/platform-macOS-black.svg" alt="Platform: macOS"></a>
  <a href="../macos-dns-test.sh"><img src="https://img.shields.io/badge/shell-bash_3.2+-4EAA25.svg?logo=gnubash&logoColor=white" alt="Shell: Bash 3.2+"></a>
  <a href="../.github/workflows/ci.yml"><img src="https://img.shields.io/badge/linted-shellcheck-yellow.svg" alt="Linted with ShellCheck"></a>
</p>

**`macos-dns-test.sh`** 是一款用于诊断 macOS 上 DNS、VPN/代理以及网络过滤问题的脚本。它会采集完整的网络快照，沿每一条解析路径并对目标域名发起端到端（e2e）请求测试，随后给出最可能的原因以及访问中断所在的网络层级。最终会生成一份纯文本报告，可直接发送给技术支持团队。

- [快速开始](#快速开始)
- [你会得到什么](#你会得到什么)
- [工作原理](#工作原理)
- [文件夹访问与隐私](#文件夹访问与隐私)
- [运行要求](#运行要求)
- [命令行参数](#命令行参数)
- [参与贡献](#参与贡献)
- [许可证](#许可证)

## 快速开始

```bash
DNS_DIAG_LANG=zh bash <(curl -fsSL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh")
```

（在简体中文 macOS 上会自动选择中文界面，因此 `DNS_DIAG_LANG=zh` 可省略。）

<details>
<summary>先下载查看，再运行</summary>

```bash
curl -fL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh" -o /tmp/macos-dns-test.sh
bash /tmp/macos-dns-test.sh
```

在本地克隆仓库中运行：`./macos-dns-test.sh`。

</details>

运行过程中会发生以下事情：

1. 脚本会询问要检查的域名——支持拉丁字母或西里尔字母（IDN），格式为 `name.zone`。
2. 说明为何需要管理员密码（输入时不会回显字符，这是正常现象）并请求输入：部分检查项需要 `sudo` 权限。
3. 检查西里尔字母（IDN）域名需要 `python3`。如果系统中未安装，脚本会询问是否安装 `Homebrew + python3`，或者由你手动输入 punycode 形式。
4. 在第 `7/12` 步时，macOS 可能会拒绝脚本访问 `~/Library` 中的部分文件夹。此时脚本会列出这些文件夹并询问是否授予访问权限——详情见[文件夹访问与隐私](#文件夹访问与隐私)。
5. 运行结束后，终端会显示「检查结果」汇总块（结论、可能的问题、参考说明）及报告路径，并自动打开 Finder 选中该报告文件，方便直接拖拽到聊天软件或邮件中发送。
6. 如果终端的「完全磁盘访问权限」是在本次运行期间开启的，脚本会在结束时提醒你将其关闭。

界面与报告语言默认跟随 macOS 系统语言。如需强制指定，可在运行命令前设置 `DNS_DIAG_LANG=zh`（支持 `ru|en|zh|tr|es|de`）。

> [!WARNING]
> **发送报告前请先检查内容**：报告中包含本地和公网 IP 地址、主机名、路径以及部分系统日志片段。在开始采集之前，脚本会列出将要收集的数据项并请求你确认创建报告（使用 `--yes` 时会自动确认）。

## 你会得到什么

报告文件会保存在当前目录下，命名为 `<user>_<host>_dns_diag_<YYYYMMDD_HHMMSS>.txt`。建议从顶部的汇总部分开始阅读（以下数值仅为示例）：

```text
>> E2E_RESULT
url=https://example.com
resolve_phase=ok
connect_phase=ok
tls_phase=fail
http_phase=not_run
verdict=FAIL

>> PRIMARY_CLASSIFICATION
PRIMARY_CLASSIFICATION=tls_certificate_or_trust_issue
MOST_LIKELY_LAYER=tls
HUMAN_STATUS=测试部分通过：主机可达，但 TLS 证书未通过信任校验

>> EXEC_SUMMARY
1. [HIGH/70] TLS certificate untrusted (layer=tls)
   evidence: connect ok, tls handshake fail
   next: 检查拦截代理或网络过滤器的证书
```

接下来依次是 `DNS_ONLY_RESULT`（每个解析器的结果汇总）、`EVIDENCE_MATRIX`（所有假设及其证据、置信度和下一步排查建议）、「可能导致 DNS 问题的原因」以及「仅供参考（非故障）」——即看起来可疑但实际并非故障的现象（例如在通过 VPN 使用 split-DNS 时，本地 DNS 返回 NXDOMAIN）。如果有某项检查未能完成，报告末尾会出现 **REPORT INCOMPLETE（报告不完整）** 区块并说明原因。

## 工作原理

<p align="center">
  <img src="../assets/readme/how-it-works.svg" width="100%" alt="四个阶段：系统快照（步骤 1–10）、DNS 服务器与路由（步骤 11）、VPN 路径、外部解析器与端到端请求（步骤 12）、综合结论与报告">
</p>

**系统快照（步骤 1–10）。** 采集 DNS 与代理配置（`scutil`、`networksetup`）、PF 防火墙及其所有 anchor 规则、网络扩展（NetworkExtension）与 VPN/代理进程、launchd 服务、本地端口监听情况、短时 DNS 流量抓包以及 `mDNSResponder`/NetworkExtension 日志。

**DNS 服务器与路由（步骤 11）。** 通过发现的每一个 DNS 服务器（`scutil`、`networksetup`、`/etc/resolv.conf`）以及系统解析器测试目标域名，同时记录默认路由、路由表和 `utun` 接口状态。

**VPN 路径、外部解析器与端到端测试（步骤 12）。** 通过每个接口（包括 VPN 的 `utun`）的 scoped resolver 检测域名，同时考虑 `/etc/resolver` 和 `/etc/hosts`。随后通过独立的 Cloudflare 和 Google 解析器（UDP-53、TCP-53、DoH）进行查询，并将结果与系统解析结果交叉比对，从而判断是本地 DNS 异常/被劫持、域名在外部被封锁，还是仅 53 端口遭到过滤。最后使用 `curl` 走完完整链路：resolve → connect → TLS → HTTP。

**综合结论。** 将采集到的事实归纳为带置信度（HIGH/MED/LOW）的假设，并按层级定位：解析器、隧道、路由、PF 策略、流量拦截器、TLS、外部网络。

除常规检查外，脚本还能识别以下复杂场景：

- **PF 路由绕过。** 检查所有 anchor（包括嵌套的 `com.apple/*`）中的 `route-to`、`rdr`、`divert-to` 规则，识别绕过系统路由表重定向流量的配置。
- **DPI 绕过工具。** 通过服务、进程、安装路径及 PF anchor 检测 ZapretMac (Flowseal)、zapret (`tpws`/`dvtws`)、SpoofDPI、ByeDPI (`ciadpi`)，区分工具是「正在运行」还是「仅已安装」，并给出停止方法。典型症状：DNS 解析正常，但访问 VPN 内网资源一直卡到超时，因为流量经由 Wi-Fi/以太网绕过了隧道。
- **Split-DNS。** 如果域名仅通过 VPN 解析，其他 DNS 服务器解析失败不会被误判为故障。
- **隧道叠加冲突。** 当多个客户端同时运行时——例如 Happ (xray) 设置了系统代理 `127.0.0.1:10809`，而企业 VPN（NGate、AnyConnect 等）拉起了指向内网路由的 `utun`——此时 `ping`/`host` 走路由表可以连通，但浏览器会把请求发给系统代理，从而绕过 VPN 导致访问失败。脚本会找出代理和每个 `utun` 接口的归属进程，通过系统代理重放浏览器请求（`PROXY_E2E_RESULT`），与直连路径对比，并提示应将哪个域名加入代理例外或 `direct` 规则。脚本还会单独识别路由冲突：域名由一个隧道的 DNS 解析，但发往该 IP 的流量却进入了另一个隧道或绕过了 VPN。对于 DNS 叠加冲突（同时开启两个 VPN，且「多余」VPN 的 DNS 排在解析顺序首位，例如 Pritunl/OpenVPN 推送了 `8.8.8.8` 覆盖了 NGate 的 split-DNS），脚本会识别出实际负责该域名的解析器及其所属隧道。在 `TUNNEL_ARBITRATION` 区块和终端的「隧道与代理」汇总中，每个客户端都会被标明角色：**保留**（该域名经由它解析和路由）、**冲突**（劫持了 DNS、路由或浏览器流量）或**不影响此域名**。对于产生冲突的客户端，脚本会给出针对该客户端的具体修复建议。

## 文件夹访问与隐私

**读取范围。** 脚本会收集大量系统信息：网络配置、服务、进程、防火墙规则和系统日志。在第 `7/12` 步中，脚本仅按**文件夹名称**在 `~/Library` 中查找 VPN/代理应用的配置目录——不会读取文件内容，并自动跳过 Apple 系统目录（`com.apple.*`）以及个人数据目录（通讯录、日历、邮件等）。

**如果 macOS 拒绝访问某些文件夹。** `~/Library` 中的部分目录（例如 `Application Support/FileProvider`、`Caches/CloudKit`）会被 macOS 默认拒绝且不弹出授权提示，只能通过「完全磁盘访问权限」开启。遇到这种情况时，脚本会：

1. 列出无法访问的文件夹，并询问是否授予权限；
2. 打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」；
3. 提示开启 `Terminal`（如果列表中没有：点击 `+` → 应用程序 → 实用工具 → 终端）并按回车键继续；
4. 重新执行扫描；
5. 在结束时提醒关闭终端的「完全磁盘访问权限」：该权限仅在脚本运行期间需要（系统设置 → 隐私与安全性 → 完全磁盘访问权限）。

> [!TIP]
> 如果 macOS 提示退出终端，请选择 **「稍后」**，否则诊断会被中断。如果权限没有立即生效，脚本会提示你重启终端后重新运行诊断。

授予此权限是可选的：如果不授权，诊断仍会继续，只是第 `7/12` 步会在终端和报告中标记为不完整（`APP_CONFIG_SCAN_ACCESS` 及 REPORT INCOMPLETE 区块）。如需重置此前授予终端的权限，可运行：`tccutil reset All com.apple.Terminal`。

**外部网络请求。** 默认情况下，脚本会访问 Cloudflare（`1.1.1.1`、`cloudflare-dns.com`）和 Google（`8.8.8.8`、`dns.google`）的公共 DNS/HTTPS 服务以执行独立解析校验，同时也会访问俄罗斯（`yandex.ru`、`2ip.ru`、`ip.beget.ru`、`ip.mail.ru`）和全球（`1.1.1.1`、`api.ipify.org`、`ifconfig.me`、`icanhazip.com`）公网 IP 查询服务（分别通过直连和系统代理检测外网 IP）。可使用 `--no-external-dns` 禁用所有外部请求。

## 运行要求

| 组件 | 要求 | 说明 |
| --- | --- | --- |
| macOS | 必需 | 已在 macOS Tahoe 26 上测试通过 |
| `bash` | 必需 | 系统自带的 `/bin/bash` 3.2 即可 |
| `sudo` | 必需 | 部分检查项需要管理员权限 |
| `dig` | 推荐 | 缺失时会自动回退使用 `nslookup` |
| `python3` | 可选 | 用于处理西里尔字母（IDN）域名 |
| `brew` | 可选 | 经用户确认后，脚本可自动安装 |

## 命令行参数

不带参数运行时脚本进入交互模式。如需自动化执行：

```bash
./macos-dns-test.sh --domain=example.com --yes --output=/tmp/report.txt
```

| 参数 | 用途 |
| --- | --- |
| `--domain=<host>` | 直接指定域名，不再交互询问 |
| `--yes` | 对所有提示自动回答「是」（包括安装 Homebrew/python3），并跳过文件夹访问权限询问 |
| `--output=<path>` | 指定报告输出路径，替代默认的 `./<user>_<host>_dns_diag_<ts>.txt` |
| `--no-external-dns` | 不访问外部 DNS/DoH（Cloudflare、Google）以及公网 IP 查询服务 |
| `--no-open` | 运行结束后不自动打开 Finder 定位报告文件 |
| `--verify-integrity` | 运行前将脚本的 sha256 校验和与 `checksums.txt` 比对（仅限本地克隆仓库，详见下文） |

环境变量：`DNS_DIAG_LANG=ru|en|zh|tr|es|de` 用于强制指定界面与报告语言（例如 `DNS_DIAG_LANG=zh`）；`NO_COLOR=1` 关闭彩色输出；`DNS_DIAG_BG=dark|light` 在自动检测失效时手动指定终端背景色（深色背景下提示文字会使用亮白色）。在非交互式终端或 CI 环境中，脚本不会询问文件夹访问权限，也不会打开 Finder；当输出目标不是终端时，颜色和加载动画也会自动关闭。

## 参与贡献

<details>
<summary>测试、代码检查、CI、git hooks 与完整性校验</summary>

### 测试与代码检查

测试默认使用俄语界面运行（在 `tests/lib/extract.bash` 中设置了 `DNS_DIAG_LANG=ru`），多语言切换与翻译完整性由 `i18n.bats` 覆盖。测试基于 [bats-core](https://github.com/bats-core/bats-core)，位于 `tests/` 目录，直接从 `macos-dns-test.sh` 提取函数（`tests/lib/extract.bash`），因此始终验证最新代码。

```bash
brew install bats-core shellcheck bash
shellcheck -S warning macos-dns-test.sh scripts/*.sh
bats tests/*.bats
```

> [!NOTE]
> 在系统自带的 `/bin/bash` 3.2 下，bats 无法识别名称中包含西里尔字母的测试（`bats: unknown test name`），因此需要使用 Homebrew 安装的 bash 来运行 bats。不过 `cli_flags.bats` 中的完整脚本运行测试仍然会在 `/bin/bash` 下执行，与真实用户环境保持一致。

| 测试文件 | 验证内容 |
| --- | --- |
| `cli_flags.bats` | 命令行参数与完整的非交互式运行流程 |
| `hypotheses.bats` | 假设推理引擎与置信度计算 |
| `split_dns.bats` | 通过 VPN 使用 split-DNS 时本地 DNS 返回 NXDOMAIN 的场景 |
| `external_consistency.bats` | 外部解析器与系统解析器响应的一致性比对 |
| `device_ips.bats` | 报告采集同意确认、本地 IPv4/IPv6 与 APIPA 解析、公网 IP（俄罗斯及全球服务池、代理路径） |
| `dpi_bypass.bats` | PF anchor 重定向规则及 DPI 绕过工具特征识别 |
| `app_config_scan.bats` | 第 7 步应用配置扫描、受限文件夹及授权提示逻辑 |
| `regex_regression.bats` | `scutil --dns` 输出解析回归测试 |
| `report_capture.bats` | 确保 `tcpdump` 超时后不会继续向报告追加数据包 |
| `spinner.bats` | 确保加载动画不会卡死，且在 bash 3.2 下无警告输出 |
| `reveal_report.bats` | 在 Finder 中定位报告文件及禁止打开的场景 |
| `detail_color.bats` | 根据终端背景色自动选择提示文字颜色 |
| `i18n.bats` | 语言选择、多语言帮助信息以及非俄语运行中不包含未翻译文本 |

CI（`.github/workflows/ci.yml`）会在每次 push 和 PR 时，于 `macos-latest` 环境中运行 ShellCheck 和全部测试。

### Git hooks 与完整性校验

```bash
./scripts/install-git-hooks.sh
```

在提交 `macos-dns-test.sh` 时，`.githooks/pre-commit` 钩子会自动更新 `# Last Modified:` 和 `SCRIPT_VERSION` 中的日期，并重新计算 `checksums.txt`。

`--verify-integrity` 会计算脚本的哈希值并与 `checksums.txt` 比对，用于防止本地克隆文件意外损坏。该参数仅在脚本同级目录存在 `scripts/integrity-lib.sh` 时生效（即不适用于通过 `curl` 直接运行）。为防范下载过程中被篡改，`integrity-lib.sh` 已支持 `minisign` 签名校验（`VERIFY_MODE=strict` + `DNS_DIAG_MINISIGN_PUBKEY`），不过仓库中目前尚未启用签名公钥。

</details>

## 许可证

MIT — 详见 [`LICENSE`](../LICENSE)。
