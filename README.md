<div align="center">

![Lunelle Route Banner](assets/promo/hero-banner.png)

# Lunelle Route

**跨平台极光磨砂代理客户端 · Windows PC & Android**

基于 **Mihomo (Clash.Meta) `v1.19.34`** 内核与 **Aurora Fjord 2.0** 极光峡湾磨砂视觉语言，  
专注 **低延迟链式代理**、**隐私 DoH 零泄漏**、**Gemini / Antigravity（反重力）全链路分流** 与 **全品牌安卓/Windows 开箱即用体验**。

[![Windows PC](https://img.shields.io/badge/Windows%20PC-v1.3.9%20Portable-1f58ba?style=flat-square&logo=windows)](https://github.com/Anking8704/LunelleRoute/releases/latest)
[![Android APK](https://img.shields.io/badge/Android-v1.3.6%20(API%2029--35)-1589a8?style=flat-square&logo=android)](https://github.com/Anking8704/LunelleRoute/releases/latest)
[![Core](https://img.shields.io/badge/Core-Mihomo%20v1.19.34-6942a9?style=flat-square)](https://github.com/MetaCubeX/mihomo)
[![License](https://img.shields.io/badge/License-GPL--3.0-22c55e?style=flat-square)](LICENSE)

</div>

---

## 核心特性一览

![Lunelle Route Core Capabilities](assets/promo/features-showcase.png)

- **ISP 静态住宅 IP 跨配置链式适配**：无需切订阅即可跨配置直接选用其他已保存配置中的住宅落地，支持粘贴/导入 Clash YAML 及一键提取到独立住宅库；防串 IP 严格模式在来源变更/链路断开时严格阻断回退，并阻断 WebRTC/STUN 泄漏，PC 端提供独立链路出口体检。
- **原生低延迟链式代理（Chained Proxy）**：使用 Mihomo 原生 `dialer-proxy` 双跳直连（零二次回环），自动剥离双层 `smux` 防止高延迟卡顿，内置 `fallback` 自动容灾回退与智能中转/落地加权推荐。
- **隐私 DoH 加密引导与零泄漏**：基于数字 IP 的 HTTPS DoH 并发竞速（自动优选阿里公共 DNS / Cloudflare），绝不静默回退系统明文 DNS；隐私模式下本地 `NXDOMAIN` 拦截 `*.lan` / `*.local` / `WORKGROUP`，内置 Windows NCSI 与全品牌安卓 Wi-Fi 认证门户 Fake-IP 豁免。
- **Gemini & Antigravity（反重力）专属全链路分流**：
  - 精确守护 13 个 Gemini 核心域名 + `UDP 443 (QUIC)` 自动阻断，解决“网页能开但 App 断流/地区错判”。
  - **Windows PC 端原生适配 Google Antigravity（反重力）**：同步覆盖 `antigravity.google`、`cloudcode-pa` / `daily-cloudcode-pa`、`aiplatform`、`antigravity-unleash.goog` 等 19 条核心域名及 `Antigravity.exe`、`language_server_windows_x64.exe`、`agy.exe` 等 6 个后台进程（自动放行 `127.0.0.1` / `::1` 本地回环），并提供一键复制 PowerShell 代理环境变量。
- **极速内核调优与防限流测速**：默认开启 `tcp-concurrent` 并发建连与 `unified-delay` 统一延迟；批量测速采用**同入口域名轮询错峰 + 单入口并发上限 + 失败节点温和自动重试 1 次**，显著降低共享中转入口限流误判。
- **实时连接监控与脱敏诊断**：PC 端支持实时连接查看与单条/全部断开；Android 端支持按需开启内存级脱敏连接轨迹监控（IPv4/IPv6 占位脱敏 + 错误白名单）。

---

## 双端统一体验（Windows PC + Android）

![Lunelle Route Dual-Platform Showcase](assets/promo/dual-platform.png)

| 能力矩阵 | Windows PC (`desktop/` · **v1.3.9**) | Android (`android/` · **v1.3.6**) |
| --- | --- | --- |
| **运行内核** | Mihomo `v1.19.34` (windows-amd64) + 签名 `wintun.dll` 0.14.1 | CMFA `v2.11.37` (Mihomo `v1.19.34`) + JNI `liblunelle.so` |
| **接管方式** | 互斥双模式：`系统代理模式` / `虚拟网卡模式 (TUN: mixed/gvisor/system)`，含启动前冲突 TUN 检测 | Android `VpnService` TUN（默认 MIPS 极速转发 / 可切 gVisor），支持应用分流 |
| **链式代理** | 原生 `dialer-proxy`、AI 多场景（Gemini / 反重力 / ChatGPT / Claude）、单实例一键优选最优中转 | 原生 `dialer-proxy`、三步小白引导、AI 多场景预设、中转/落地智能推荐 |
| **性能优化** | `tcp-concurrent`、`unified-delay`、`keep-alive 15s`、同入口防限流测速 | `tcp-concurrent`、`unified-delay`、同入口错峰与温和重试测速 |
| **系统集成** | 系统托盘、休眠唤醒自愈、开机静默自启、窗口关闭自动清理代理与内核 Job Object | 16 KiB 页对齐（Android 15/16）、通知栏实时网速、多品牌手机全适配 |

---

## 快速下载与安装

请前往 [**Releases 页面**](https://github.com/Anking8704/LunelleRoute/releases/latest) 下载对应安装包，并可对照 `SHA256SUMS.txt` 校验文件完整性：

- **Windows 10 / 11 (x64)**：`LunelleRoute-PC-1.3.9-x64-portable.exe`（绿色便携单文件，内置签名 WinTun 驱动，开箱即用）
- **Android 10 – 16**：
  - 绝大多数现代手机首选：`LunelleRoute-1.3.6-arm64-v8a-dev.apk`
  - 旧款 32 位 ARM 手机：`LunelleRoute-1.3.6-armeabi-v7a-dev.apk`
  - 模拟器 / x86 平板：`LunelleRoute-1.3.6-x86_64-dev.apk`
  - ARM64 + ARMv7 通用包：`LunelleRoute-1.3.6-universal-dev.apk`

> **Windows 虚拟网卡 (TUN) 使用提示**：如本机同时装有 Clash Verge 或其他 VPN 客户端，启用 Lunelle Route 虚拟网卡前请先关闭其他代理的 TUN 模式，避免多虚拟网卡路由冲突。

---

## 仓库目录结构与从源码构建

```text
LunelleRoute/
├── assets/promo/        # Aurora Fjord 2.0 宣传与展示素材
├── desktop/             # Windows PC 客户端（Electron 45 + Mihomo）
└── android/             # Android 客户端（原生 Java + JNI + CMFA）
```

- **构建 Windows PC 版**：参见 [desktop/README.md](desktop/README.md)（`npm install` → `npm run fetch-core` → `npm test` → `npm run dist:portable`）
- **构建 Android APK**：参见 [android/README.md](android/README.md)（`python3 scripts/build.py arm64-v8a` → `python3 scripts/verify_apk.py ...`）

---

## 开源许可

本项目遵循 **GPL-3.0** 协议开源，详见 [LICENSE](LICENSE) 及各子目录下的第三方许可声明。
