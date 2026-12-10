# Lunelle Route PC Architecture & Multi-Agent Contract

Version: `1.3.1` · Target: Windows x64 (cross-platform ready core) · Core: Mihomo `v1.19.34` (aligned with Android CMFA v2.11.37).

## 1. Directory & File Ownership (Zero Overlap)
- `src/core/*` + `test/core.test.mjs` → **Astra (`gpt-6.2-astra`)**
- `src/system/*` + `electron/*` + `scripts/*` + `test/system.test.mjs` → **Sol (`gpt-6.2-sol`)**
- `src/renderer/*` → **Main Controller / Frontend Lead (Gemini 4 Neon)**
- `README.md` + `docs/PC-FAQ.md` + `test/fixtures/*` → **DeepSeek (`deepseek-v4.1-flash`)**

## 2. Core Module Contract (`src/core/`)
All modules use CommonJS (`module.exports`) so Electron main process and Node `--test` can import directly with zero build step.

### `src/core/store.js`
- `createStore(dataDir)` -> returns store instance persisted atomically (`state.json` + `profiles/<id>/import.yaml`):
  - `getState()` -> `{ activeId, profiles: [{ id, name, url, quotaHeader, quotaTime, quota }], settings, selections, geminiTargets, dnsTargets, lastTestSummary }`
  - `settings`: `{ mode: 'rule'|'global'|'direct', systemProxy: true, tunMode: false, ipv6: false, blockQuic: true, strictRoute: true, dnsHijack: true, privacyDns: false, privacyProvider: 'auto'|'ali'|'cf', customDns: false, customDnsYaml: string, themeMode: 'system'|'light'|'dark' }`
  - `saveSettings(patch)` -> merges & persists settings
  - `importSubscription({ existingId, name, url })` -> HTTPS-only fetch (max 8 MiB, max 5 redirects, parses `subscription-userinfo`), validates YAML via `profileConfig.validateProfile`, defaults empty name to `"我的订阅"` / `"我的订阅 2"`, migrates legacy names via SHA-256 (zero plaintext brand literals in code!).
  - `importYaml({ existingId, name, text })` -> validates & stores local YAML.
  - `renameProfile(id, name)` / `deleteProfile(id)` / `setActiveProfile(id)`
  - `setSelection(profileId, group, node)` / `setGeminiTarget(profileId, target)` / `setDnsTarget(profileId, target)`
  - `readRawProfile(id)` -> raw YAML string
  - `parseQuota(header)` -> `{ used, total, remaining, expire, ratio, tone: 'neutral'|'good'|'warning'|'bad', display, details }`

### `src/core/dohBootstrap.js`
- `probeDoh({ provider: 'auto'|'ali'|'cf', ipv6: false, budgetMs: 4900 })` -> `{ ok, provider, winnerUrl, runtimeUrls, errorCode, errorMessage, probedAt }`
  - Probes numeric HTTPS DoH endpoints (`223.5.5.5`, `223.6.6.6`, `1.1.1.1`, `1.0.0.1`, plus IPv6 when enabled) with real wire-format `example.com IN A` DNS POST, validating HTTP 200, `application/dns-message`, NOERROR & A record. Never falls back to plaintext DNS.

### `src/core/profileConfig.js`
- `DEFAULT_DNS` constant
- `validateProfile(rawYaml)` -> parsed object (must have `proxies` or `proxy-providers`)
- `validateDnsOverride(yamlText)` -> parsed DNS map (must have non-empty `nameserver`)
- `extractTargets(rawYaml)` -> list of selectable group/proxy names
- `renderRuntimeConfig({ rawYaml, settings, mixedPort, controllerAddr, controllerSecret, geminiTarget, dnsTarget, dohRuntimeUrls, tunEnabled })` -> `{ yaml, appliedSummary }`:
  - Preserves original `proxies` and `proxy-providers` YAML subtrees verbatim (VMess TLS/SNI/WS fidelity!).
  - Sets `mixed-port`, `external-controller`, `secret`, `allow-lan: false`, `log-level: info`, `ipv6`.
  - Rule precedence:
    1. Subscription reachable `REJECT` / `REJECT-DROP` rules
    2. Optional `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` when `settings.blockQuic && useRules`
    3. Gemini 13 exact domains (`gemini.google.com`, `bard.google.com`, `generativelanguage.googleapis.com`, `alkalimakersuite-pa.clients6.google.com`, `proactivebackend-pa.googleapis.com`, `robinfrontend-pa.googleapis.com`, `assistant-s3-pa.googleapis.com`, `geller-pa.googleapis.com`, `aistudio.google.com`, `makersuite.google.com`, `ai.google.dev`, `deepmind.google`, `deepmind.com`) -> `geminiTarget`
    4. Remaining subscription rules + `MATCH`/`FINAL`
  - Privacy DNS mode: uses `dohRuntimeUrls`, disables `fallback`/`nameserver-policy`, optional `#<dnsTarget>` suffix on website resolvers only.
  - Optional `tun` block (`enable: true, stack: 'gvisor', auto-route: true, auto-detect-interface: true, strict-route: settings.strictRoute, dns-hijack: ['any:53']`) when `tunEnabled`.

### `src/core/mihomoClient.js`
- `createMihomoClient({ host, port, secret })`:
  - `waitReady(timeoutMs)` -> polls `/version`
  - `getProxies()` / `selectProxy(group, name)` / `testDelay(name, url, timeoutMs)` / `testGroupDelays(group, url, timeoutMs)`
  - `getTrafficStream(onSample)` -> WebSocket/HTTP chunked stream of `{ up, down }`
  - `getLogStream(onLog)` -> stream of `{ type, payload }`
  - `closeAll()`

### `src/core/lineTest.js`
- `testGoogleWeb({ mixedPort, timeoutMs })` -> `{ ok, status, latencyMs, stage, summary, tone }`
- `testNodeLatency({ client, mixedPort, group, node })` -> median of 3 HTTPS probes
- `testNodeBandwidth({ mixedPort, signal })` -> Cloudflare 4 MiB down / 2 MiB up (Mbps)

### `src/core/diagnostics.js`
- `exportRedactedDiagnostics({ appVersion, status, settings, dohState, lastError, proxyInfo })` -> plain text with ZERO URLs, ZERO hostnames, ZERO UUIDs/secrets.

## 3. Electron IPC Contract (`window.lunelle` exposed by `electron/preload.js`)
Every method returns a Promise (or unsubscribe fn for events):
- `getBootstrap()` -> `{ version, platform, arch, coreAvailable, elevated, state, status }`
- `connect()` / `disconnect()` / `reconnect()`
- `updateSettings(patch)` -> updated state
- `importSubscription({ existingId, name, url })` -> updated state
- `importLocalYaml()` -> opens native file dialog -> updated state
- `renameProfile(id, name)` / `deleteProfile(id)` / `setActiveProfile(id)`
- `setGeminiTarget(target)` / `setDnsTarget(target)`
- `getGroups()` -> `[{ name, type, now, count, proxies: [{ name, type, delay, isGroup }] }]`
- `selectNode(group, node)` -> `{ ok }`
- `testAllDelays(group)` -> live updates delays
- `testNode({ group, node, mode: 'latency'|'bandwidth'|'google' })` -> result object
- `checkGoogleWeb()` -> `{ ok, summary, detail, latencyMs, tone }`
- `getRecentGoogleLogs()` -> `string[]`
- `exportDiagnostics()` -> `{ text, copied: true }`
- `validateDnsYaml(text)` -> `{ ok, error }`
- `windowControl(action: 'minimize'|'maximize'|'close')`
- `relaunchAsAdmin()` -> `{ ok }`
- `setChainConfig({ enabled, entry, exit, scope: 'gemini'|'all'|'select', optimizeMux?: boolean })` -> updated state
- `testChain({ entry, exit })` -> `{ ok, entryMs, exitDirectMs, chainMs, overheadMs, warnings, summary, tone }`
- `optimizeChainEntry({ exit, candidates?, maxCandidates? })` -> `{ ok, exit, bestEntry, bestChainMs, results: [{ entry, entryMs, chainMs, overheadMs, ok }] }`
- Events: `onStatus(cb)`, `onTraffic(cb)`, `onDelayUpdate(cb)`, `onTestProgress(cb)`

## 4. Chained Proxy (`dialer-proxy`) Low-Latency Contract
- `src/core/chainProxy.js`:
  - `CHAIN_PROXY_BASE_NAME = '链式落地'` (auto-deduplicated against subscription proxy/group names).
  - `analyzeChain({ rawYaml, entry, exit, optimizeMux = true })` -> `{ ok, error?, warnings: string[], entryType, exitType, supportsUdp, strippedSmux }`
    - Validates `entry` exists (proxy or proxy-group), `exit` exists as a concrete proxy (never `DIRECT`/`REJECT`/group cycle), `entry !== exit`, and checks transitive `dialer-proxy` graph for cycles.
    - Detects high-latency traps: double-mux (`smux` enabled on both or on exit when `optimizeMux: true` -> disables exit `smux` on the cloned chain node to prevent TCP-over-TCP / mux-over-mux head-of-line blocking), UDP mismatch, already-chained entry warnings.
  - `buildChainedProxy({ rawYaml, entry, exit, optimizeMux = true, takenNames })` -> `{ chainName, proxyNode, warnings }`
    - Deep-clones the concrete exit proxy without mutating the original proxy, sets `name: chainName`, `dialer-proxy: entry`, preserves all VMess/VLESS/Trojan/SS/Hysteria2 transport/TLS/SNI/WS fields, disables redundant inner `smux` when `optimizeMux` is true, enables `tfo: true` only when compatible (or avoids breaking non-TCP protocols).
  - `profileConfig.renderRuntimeConfig` accepts `chainConfig: { enabled, entry, exit, scope: 'gemini'|'all'|'select', optimizeMux }`:
    - When `enabled && entry && exit`: appends cloned `proxyNode` to `proxies` (never mutating original proxies!).
    - `scope === 'gemini'`: routes the 13 exact Gemini domains to `chainName` (zero latency overhead on everyday browsing!).
    - `scope === 'all'`: in `rule` mode rewrites/prepends or routes main traffic & adds `chainName` to `proxy-groups` / selects it for `GLOBAL` in `global` mode; also injects a dedicated `链式代理` group or exposes `chainName` in primary selector so all proxied traffic traverses `entry -> exit` while `DIRECT` / `REJECT` / China direct rules remain intact!
    - `scope === 'select'`: injects `chainName` into visible `select` proxy groups so user can pick it per-group.
    - Returns `appliedSummary.chain = { enabled, chainName, entry, exit, scope, warnings }`.
- `store.js`: persists `chainConfigs: { [profileId]: { enabled, entry, exit, scope, optimizeMux } }` and exposes `setChainConfig(profileId, config)` validated via `chainProxy.analyzeChain`.
- `rendererState()` attaches per-profile `chainEntries: [{ name, type, isGroup }]` and `chainExits: [{ name, type, serverType }]` so UI pickers only show valid entries and concrete exits.
