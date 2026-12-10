# Lunelle Route

Android 10 及以上的本地 VPN 客户端。发行 APK 面向 arm64-v8a 手机，使用 Mihomo 的 Android 内核和独立的安卓界面。首次连接时需要授予系统 VPN 权限。

## 使用

1. 在「配置」导入 HTTPS Clash/Mihomo 订阅或本地 YAML，支持含 `proxies` 或 `proxy-providers` 的配置。
2. 打开「设置」。严格路由默认打开，IPv6 默认关闭。需要自定义 DNS 时，打开「DNS 覆写」并点击「编辑 DNS」。可写 `dns:` 下的 YAML，也可粘贴带有外层 `dns:` 的完整段落。至少提供一个 `nameserver`。
3. 在「应用」搜索应用名称或包名。可选跟随配置、直连、阻断、配置内的策略组或静态节点。应用策略优先于订阅规则，并保存在各自的配置下。使用了自定义应用策略的配置会以规则模式运行。共享 Android UID 的应用共用一项设置。
4. 回到「概览」连接。连接后可以选择节点、测速。修改 DNS、应用策略或切换配置后，点击「重新连接并应用更改」。手动切换当前策略组的节点即时生效。

## 1.2.5 节点域名解析

默认通过 Android 当前的 Wi-Fi 或移动网络解析代理节点域名。节点连接前的查询使用独立通道，手机切换网络后会更新。网站和应用继续按原 DNS 配置解析。要使用订阅的节点解析策略，可在设置里关闭「用手机网络解析节点域名」。手动 DNS 覆写中指定的节点解析器优先。隐私 DNS 通过所选加密服务解析节点，可选 Cloudflare 或阿里公共 DNS。

## 1.2.4 VMess 配置和节点测试

在生成运行配置时保留原订阅中 proxies 和 proxy-providers 的 YAML 标量、引号和引用，交给内核解析。批量测延迟按节点逐一发起 Google HTTPS 204 检测。进度在首页显示，可点「取消测试」停止，结果可在策略组节点列表中查看。专用本地测试入口和节点选择独立于应用流量。节点无有效历史记录时会显示「暂无实测延迟」。网页诊断能识别内核日志中的 JSON 转义，并在有对应日志时显示 DNS、上游拨号或 WebSocket 握手失败。

## 1.2.3 转发与策略组

默认 TUN 协议栈使用 MIPS，可在设置中切回 gVisor。连接后从规则切换到全局可直接选择出口。规则模式首页展示 MATCH 兜底策略，应用专用策略仍可从全部策略组进入。缺少规则且包含多个策略组的配置会生成独立的通用节点组。网页检测会用本次请求的本地端口和目标地址匹配内核日志，并展示取得的出口。线路测试的「同址对测 Google HTTPS」同时用 TUN 及所选节点访问同一个 Google 204 地址。节点测试独立于应用流量的出站策略。订阅日志级别不足时，网页检测可能无法取得出口记录。

## 1.2.2 系统 DNS 与连接稳定性

系统 DNS 使用当前底层网络的解析器，向内核传入带端口的地址。重复的网络通知复用已有 DNS 状态。实际切换网络或系统解析器后才通知内核刷新；隐私 DNS 继续排除系统解析器。网页检测区分证书验证、连接中断及超时发生的阶段。

## 1.2.1 网页连通性与缺省路由

只有节点或 provider 的配置会自动生成可切换的策略组和匹配所有流量的规则。订阅已有策略组但缺少规则时会使用首个可见策略组。已有规则维持订阅指定的处理方式。跟随订阅的全局模式现在也会应用已选出口。首页“VPN 已启动”表示隧道已经建立。点击“检测网页”会通过该 VPN 的 DNS 与网络连接访问 Google 的 204 检测地址，并显示这一次的结果。检测按需进行。

## 1.2 节点测试与订阅额度

首页「线路测试」可选择独立测试节点。仅测延迟会发起三次 HTTPS 请求并取中位数。完整测试另下载 4 MiB、上传 2 MiB，显示两项有效传输速率（Mbps），包含往返及服务响应开销。测试服务为 Cloudflare Speed，测量的是该节点到此服务的表现。可在测试期间取消。结果按配置保存，包含节点和时间。下方的「批量测延迟」使用订阅和内核的健康检查机制。在线切换节点立即生效，断开时可预选静态节点，或从上次打开过的策略组预选缓存节点。

订阅备注可自行编辑，留空时依次使用“我的订阅”“我的订阅 2”。下载用蓝色，上传用紫色，曲线与数字一致。订阅余量到 20% 及以下会显示提醒，到 5% 及以下会使用红色，并附文字说明。

订阅的剩余额度显示在首页，配置页还有已用、总量、服务商提供的到期日和上次更新时间。更新订阅可以一并刷新额度。余量按服务商返回的 subscription-userinfo 中的总量减上传量与下载量计算。1 GiB 等于 1024³ 字节。服务商未提供完整额度时会显示“剩余额度未提供”。本地 YAML 没有订阅响应头。

## 首页与 DNS

首页显示内核每秒的上下行速率、近期曲线与本次流量，通知栏同步显示速率。首页可选「规则」「全局」「直连」。全局模式从 GLOBAL 组切换节点。规则模式应用独立应用策略、Gemini 预设和订阅规则。打开「Gemini 分流」可把 Gemini 与承载它的 Google App 指到同一出口，选择出口后自动进入规则模式，开启连接后可查看近期匹配记录。Google App 的其他流量也会走所选出口。

「DNS 劫持」接管进入 TUN 的 TCP/UDP 53 查询。「隐私 DNS」同时接管局域网，强制劫持普通 DNS，使用 IP 地址访问所选公共 DoH 服务，覆盖订阅里的明文、分域和回退解析器。「隐私 DNS 出口」可为常规域名选择经指定节点的加密 DNS。引导解析和节点自身的域名使用直连 DoH。该功能作用于内核管理的 DNS；应用自带的 DoH、DoT、第三方 VPN 及操作系统豁免流量有独立路径。

## 路由行为

| 开关 | 打开 | 关闭 |
| --- | --- | --- |
| IPv6 | 给 TUN 分配 IPv6 地址，为已启用的地址族下发路由 | 只配置 IPv4，Android 阻断受 VPN 管理的应用使用 IPv6 |
| 严格路由 | 为启用的地址族下发默认路由，包括局域网。普通 DNS 拦截由独立劫持开关控制 | 放行局域网地址，继续接管公网和虚拟 DNS 地址 |
| DNS 覆写 | 使用自定义 DNS 段，取消订阅附加的系统 DNS；关闭 IPv6 时同步关闭解析器的 IPv6 选项 | 使用订阅 DNS。未提供时采用内核默认解析设置 |

「直连」由 TUN 内的 DIRECT 出站处理。严格路由适用于 VPN 已连接期间。需要断开时也阻止联网，可在 Android 的系统 VPN 设置中开启「始终开启 VPN」和「阻止未使用 VPN 的连接」。应用内自行发出的 DoH、DoT 等加密 DNS 连接仍依照普通连接规则转发。

## 从源码构建

构建脚本同时支持 Linux x86_64 与 Windows x86_64，使用 Python 3、JDK 17 或 21、Android SDK Platform 35、Build Tools 35.0.0 和 NDK r27。支持构建 `arm64-v8a`、`armeabi-v7a`、`x86_64` 以及包含 ARM64+ARMv7 双架构的 `universal` 包。可通过环境变量 `BUILD_TOOLS`、`ANDROID_JAR` 覆盖 SDK 内相应文件的位置。

```bash
export JAVA_HOME=/path/to/jdk
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d
export ROUTE_KEYSTORE=/path/to/private-release.p12
export ROUTE_ALIAS=route
read -rsp 'Keystore password: ' ROUTE_KS_PASS
export ROUTE_KS_PASS
python3 scripts/build.py arm64-v8a
# 或构建其他架构：armeabi-v7a / x86_64 / universal
# 开发调试可使用 --dev-sign 生成隔离测试签名包（带 -dev 后缀，绝不覆盖正式包）
```

使用自己持有的签名密钥。脚本会下载并核对固定版本的 Android 原生内核、SnakeYAML、OkHttp 与 Okio，再编译 JNI、Java 和资源，完成 16 KiB 对齐及签名校验。输出在 `build/<variant>/`，并可用 `python3 scripts/verify_apk.py <apk> --expect-variant <variant> [--release]` 执行自动化门禁检验。本项目使用 GPL-3.0。内核、规则数据及 YAML 解析器来源见 licenses 目录。

生成 APK 后可运行本地回归检查（Linux 使用 `:` 分隔 classpath，Windows PowerShell 使用 `;`）：

```bash
mkdir -p build/checks
CP=".cache/snakeyaml-2.3.jar:.cache/okhttp-3.14.9.jar:.cache/okio-1.17.2.jar:build/arm64-v8a/classes.jar:$ANDROID_HOME/platforms/android-35/android.jar"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -cp "$CP" -d build/checks tests/RouteChecks.java
"$JAVA_HOME/bin/java" -cp "build/checks:$CP" app.lunelle.route.RouteChecks
```
