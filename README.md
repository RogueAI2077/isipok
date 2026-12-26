# IsIPOK — IP Forensics & Fake Residential IP Checker / IP 纯净度法证检测工具

> **Is IP OK?** — Zero-dependency Node.js CLI + bilingual web companion (**[English: isipok.com/en](https://isipok.com/en?utm_source=github&utm_medium=readme)** · **[中文版: isipok.com](https://isipok.com/?utm_source=github&utm_medium=readme)**).

[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18-16a34a.svg)](https://nodejs.org/)
[![Web EN](https://img.shields.io/badge/Web%20(EN)-isipok.com%2Fen-1f4fd8.svg)](https://isipok.com/en?utm_source=github&utm_medium=readme)
[![Web ZH](https://img.shields.io/badge/Web%20(%E4%B8%AD%E6%96%87)-isipok.com-d44329.svg)](https://isipok.com/?utm_source=github&utm_medium=readme)

买了号称「双 ISP 住宅」的节点，单家检测站看着是家宽，结果进 Claude 还是频繁弹验证；换两家网站再查，一家说是机房，一家标了代理——到底该信谁？

**IsIPOK** 把不同维度的公开网络信号放在一起交叉核对：
- **本开源仓库（CLI）**：零外部依赖、Node.js 18+ 直接运行，在终端一键完成当前出口 IP 体检（ASN/托管关键词、RDAP 注册国交叉、PTR 冲突检测、系统时区 vs 出口时区偏差、Cloudflare 节点 & WARP、Claude / OpenAI / Gemini 端到端连通延迟），并支持多 IP 批量对比与 `--mask` 一键打码。
- **在线完整版（中文 [isipok.com](https://isipok.com/?utm_source=github&utm_medium=readme) · English [isipok.com/en](https://isipok.com/en?utm_source=github&utm_medium=readme)）**：8 源交叉体检与藏匿分（Stealth Score）、原始法证证据展开、多节点批量 PK 榜（`/batch`）、Claude 专项检测（`/claude`）、GPT 专项检测（`/gpt`）、DNS 泄露、WebRTC 检测、全球 20 节点 Ping 与 Whois / RDAP 查询。网页不保存查询 IP，右上角支持一键打码与中英文切换。

---

## 在线版预览

### 1. Claude 出口 IP 专项检测（[isipok.com/claude](https://isipok.com/claude?utm_source=github&utm_medium=readme)）

![IsIPOK Claude 专项检测示例](./docs/assets/claude-audit.png)

### 2. IP 深度法证体检（[isipok.com](https://isipok.com/?utm_source=github&utm_medium=readme)）

![IsIPOK 深度体检页示例](./docs/assets/forensics-overview.png)

---

## 命令行快速上手（零依赖，Node.js >= 18）

无需配置任何 API Key，拉取后直接运行：

```bash
git clone https://github.com/RogueAI2077/isipok.git
cd isipok

# 1. 检测当前终端出口 IP + 时区偏差 + AI 站点连通延迟
node ./bin/isipok.mjs

# 2. 截图分享时自动打码末两段（x.x.*.*）
node ./bin/isipok.mjs --mask

# 3. 批量对比多个指定 IP
node ./bin/isipok.mjs 1.1.1.1 8.8.8.8

# 4. 输出结构化 JSON（便于脚本或 CI 集成）
node ./bin/isipok.mjs --json --mask
```

也支持直接通过 `npx` 试用：

```bash
npx github:RogueAI2077/isipok --mask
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

## 检测方法论与在线工具导航

- **法证口径说明**：见 [`docs/FORENSICS_METHODOLOGY.md`](./docs/FORENSICS_METHODOLOGY.md)
- **在线深度体检**：[https://isipok.com](https://isipok.com/?utm_source=github&utm_medium=readme)
- **Claude 专项检测**：[https://isipok.com/claude](https://isipok.com/claude?utm_source=github&utm_medium=readme)
- **多节点批量 PK**：[https://isipok.com/batch](https://isipok.com/batch?utm_source=github&utm_medium=readme)
- **GPT 专项检测**：[https://isipok.com/gpt](https://isipok.com/gpt?utm_source=github&utm_medium=readme)

---

## English Summary

**IsIPOK** is a zero-dependency Node.js CLI and bilingual web companion (**[isipok.com/en](https://isipok.com/en?utm_source=github&utm_medium=readme)**) for inspecting IP purity, spotting reannounced / fake "residential" IPs, checking BGP/RDAP/GeoIP/PTR/timezone inconsistencies, and probing AI endpoint reachability.

- **English Web Tools (public records only, no queried IPs stored)**:
  - Full IP Forensics & Stealth Score: [https://isipok.com/en](https://isipok.com/en?utm_source=github&utm_medium=readme)
  - Claude Exit IP & Environment Check: [https://isipok.com/en/claude](https://isipok.com/en/claude?utm_source=github&utm_medium=readme)
  - Batch IP Comparison (up to 20 IPs): [https://isipok.com/en/batch](https://isipok.com/en/batch?utm_source=github&utm_medium=readme)
  - ChatGPT / OpenAI Exit Check: [https://isipok.com/en/gpt](https://isipok.com/en/gpt?utm_source=github&utm_medium=readme)
  - DNS Leak, WebRTC Leak, Cloudflare Edge, Global 20-Node Ping & Whois / RDAP: accessible directly from [isipok.com/en](https://isipok.com/en?utm_source=github&utm_medium=readme)
- **Zero dependencies & zero API keys required** for the CLI (`node >= 18`): run `npx github:RogueAI2077/isipok --mask`.
- **Privacy first**: supports `--mask` for sharing reports; the web app provides one-click Hide IP and does not store queried IPs.
- **Disclaimer**: Public network records and heuristic scores are provided for technical diagnostics and reference only.

## License

[MIT](./LICENSE)
