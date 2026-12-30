# IsIPOK — IP Forensics & Network Attribution Tool / IP 网络归属与路由核对工具

> **Is IP OK?** — Zero-dependency Node.js CLI + bilingual web companion (**[English: isipok.com/en](https://isipok.com/en)** · **[中文版: isipok.com](https://isipok.com/)**).

[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18-16a34a.svg)](https://nodejs.org/)
[![Web EN](https://img.shields.io/badge/Web%20(EN)-isipok.com%2Fen-1f4fd8.svg)](https://isipok.com/en)
[![Web ZH](https://img.shields.io/badge/Web%20(%E4%B8%AD%E6%96%87)-isipok.com-d44329.svg)](https://isipok.com/)

在服务器上排查网络问题时，经常需要先确认当前请求从哪个公网 IP 出去。

有时同一个 IP 在几家数据库里的运营商、网络类型和地理位置并不一致。**IsIPOK** 把这些公开记录放在一起，方便逐项核对：

- **开源 CLI（本仓库）**：使用 Node.js 18 或更新版本运行，没有第三方运行时依赖，按 MIT 协议开源。支持通过 Cloudflare `cdn-cgi/trace` 自检当前出口 IP、边缘节点和 WARP 状态，并结合 ASN 与网络类型判断、RDAP 注册信息、PTR 反向解析、时区差异、常用服务连通性探测，支持批量对比（单次最多 10 个 IP）、`--mask` 打码和 JSON 输出。
- **配套网站（[中文版 isipok.com](https://isipok.com/) · [English isipok.com/en](https://isipok.com/en)）**：运行在 Cloudflare Workers 上，提供多源交叉查询、BGP 上游与路由历史、Geofeed、公网 IPv4 的 DNSBL 查询、批量对比（最多 20 个 IP）、DNS / WebRTC / Cloudflare 专项检测和全球多节点延迟测试。部分数据可能缺失或超时，报告会根据实际获得的记录展示结果。

本仓库仅包含命令行工具与检测方法说明，不包含网站源码。网站与 CLI 的检测范围有所区别。

---

## 在终端查询公网 IP（无需安装）

使用 `curl` 可以直接获取在线服务返回的纯文本摘要：

```bash
# 当前公网出口
curl https://isipok.com

# 指定公网 IP
curl https://isipok.com/8.8.8.8

# 英文报告
curl https://isipok.com/en/8.8.8.8
```

以上命令请求在线服务，无需安装 Node.js。如果需要运行本仓库的开源 CLI、输出 JSON 或使用 `--mask` 打码功能，请参阅下面的命令行快速上手说明。

---

## 在线版预览

### 1. 网络归属与路由记录示例（[isipok.com](https://isipok.com/)）

![IsIPOK 深度体检页示例](./docs/assets/forensics-overview.png)

### 2. AI 出口环境专项检测示例（[isipok.com/claude](https://isipok.com/claude)）

![IsIPOK Claude 专项检测示例](./docs/assets/claude-audit.png)

---

## 命令行快速上手（零依赖，Node.js >= 18）

无需配置任何 API Key，拉取后直接运行：

```bash
git clone https://github.com/RogueAI2077/isipok.git
cd isipok

# 1. 检测当前终端出口 IP、ASN/RDAP/PTR、时区偏差与连通延迟
node ./bin/isipok.mjs

# 2. 跳过 AI 端点探测，并自动打码 IP 末两段（x.x.*.*）
node ./bin/isipok.mjs --no-ai --mask

# 3. 批量对比多个指定 IP（单次最多 10 个）
node ./bin/isipok.mjs 1.1.1.1 8.8.8.8

# 4. 输出结构化 JSON（便于脚本或 CI 集成）
node ./bin/isipok.mjs --json --mask
```

也支持直接通过 `npx` 试用：

```bash
npx github:RogueAI2077/isipok --no-ai --mask
```

### 终端输出示例

```text
ISIPOK CLI · Lightweight IP Purity & AI Exit Check
────────────────────────────────────────────────────────
IP Address   : 203.0.*.* (current egress)
Location     : GB · England · London
ASN / Org    : AS64512 Example Hosting Ltd
Network Type : hosting_or_cloud
Reverse DNS  : [masked].example.net (residential_ptr)
RDAP Record  : EXAMPLE-EU · RDAP=CZ · reg=2024-01-10
CF Edge      : colo=LHR · warp=off · http/2 TLSv1.3
Timezone     : local=Asia/Shanghai vs ip=Europe/London (diff +8h)
────────────────────────────────────────────────────────
Local Score  : 0/100  HIGH RISK (Datacenter / Conflict Signals)
Signals      :
  [HIGH] ASN/Org matches hosting or cloud keywords (hosting)
  [HIGH] Residential-style PTR on a hosting/cloud network
  [WARN] GeoIP country (GB) differs from RDAP registration country (CZ)
  [WARN] Local system timezone (Asia/Shanghai) differs from IP timezone (Europe/London) by 8h
```

---

## 运行测试

```bash
npm test
```

单元测试全部基于离线样本，不依赖外部网络。

---

## 隐私与使用说明

网站无需注册。检测过程中可能使用缓存，并向相关数据服务发送待查 IP。部分专项工具会在浏览器本地保留检测历史。

网页提供隐藏 IP 的开关，CLI 支持 `--mask` 参数，方便截图或分享结果。打码功能用于控制显示内容。

网络归属和评分来自公开记录及规则分析，可能受到数据缺失、更新延迟和网络环境变化的影响，仅供技术排查参考。

---

## 检测方法论与在线工具导航

- **检测口径说明**：见 [`docs/FORENSICS_METHODOLOGY.md`](./docs/FORENSICS_METHODOLOGY.md)
- **在线详细报告**：[https://isipok.com/](https://isipok.com/)
- **批量对比（最多 20 个 IP）**：[https://isipok.com/batch](https://isipok.com/batch)
- **Claude 出口检测**：[https://isipok.com/claude](https://isipok.com/claude)
- **ChatGPT 出口检测**：[https://isipok.com/gpt](https://isipok.com/gpt)

---

## English Summary

**IsIPOK** provides a zero-dependency, MIT-licensed Node.js CLI (in this repository) and a bilingual companion web app (**[isipok.com/en](https://isipok.com/en)**) running on Cloudflare Workers.

- **Open-source CLI (`node >= 18`, no runtime dependencies)**: reads the current egress IP, edge location, and WARP status from Cloudflare's `cdn-cgi/trace`, checks ASN/organization heuristics, RDAP registration records, reverse DNS (PTR), timezone differences, and optional endpoint probes. Supports batch comparison (up to 10 IPs), `--mask`, and `--json`. Try it with `npx github:RogueAI2077/isipok --no-ai --mask`.
- **Terminal curl summary (via online service)**: run `curl https://isipok.com/en` or `curl https://isipok.com/en/8.8.8.8` for a plain-text report without installing Node.js.
- **Companion Web App** (not open-sourced in this repository; distinct feature scope from the CLI):
  - Multi-source IP attribution, BGP upstreams and routing history, Geofeed, and public IPv4 DNSBL checks: [https://isipok.com/en](https://isipok.com/en)
  - Batch IP comparison (up to 20 IPs): [https://isipok.com/en/batch](https://isipok.com/en/batch)
  - Claude & ChatGPT exit checks, DNS/WebRTC diagnostics, Cloudflare network check, and multi-probe latency tests: [https://isipok.com/en/claude](https://isipok.com/en/claude) · [https://isipok.com/en/gpt](https://isipok.com/en/gpt)

### Privacy and limitations

The website does not require an account. Lookups may use cached results and send the queried IP address to external data providers. Some diagnostic tools keep local history in the browser.

The web interface provides a Hide IP option. The CLI supports `--mask` to obscure parts of the displayed address.

Network classifications and scores are based on public records and heuristic rules. Results may be incomplete or outdated and are intended for technical troubleshooting.

## License

[MIT](./LICENSE)
