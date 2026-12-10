'use strict';

const flag = value => value === true ? '开启' : value === false ? '关闭' : '未知';
const choice = (value, allowed) => allowed.includes(value) ? value : '未知';

function exportRedactedDiagnostics({ appVersion, status = {}, settings = {}, residentialCount = 0, strictNoFallback = false,
  dohState, lastError, proxyInfo } = {}) {
  // Construct every line from bounded values. Arbitrary controller messages, DNS
  // URLs, group names, exception text and configuration never enter the report.
  const version = typeof appVersion === 'string' && /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(appVersion) ? appVersion : '未知';
  const phase = typeof status === 'string' ? status : status?.phase ?? status?.state;
  return [
    'Lunelle Route PC 排障摘要', '应用版本 ' + version,
    '连接状态 ' + choice(phase, ['connected', 'connecting', 'disconnected', 'disconnecting', 'error', 'idle']),
    '路由模式 ' + choice(settings?.mode, ['rule', 'global', 'direct']),
    '系统代理 ' + flag(settings?.systemProxy), 'TUN ' + flag(settings?.tunMode),
    '严格路由 ' + flag(settings?.strictRoute), 'IPv6 ' + flag(settings?.ipv6),
    '阻止 QUIC ' + flag(settings?.blockQuic), 'DNS 劫持 ' + flag(settings?.dnsHijack),
    '手动 DNS ' + flag(settings?.customDns), '隐私 DNS ' + flag(settings?.privacyDns),
    '住宅 IP 数量 ' + (Number.isSafeInteger(residentialCount) && residentialCount >= 0 && residentialCount <= 64 ? residentialCount : 0),
    '住宅防泄漏 ' + flag(settings?.residentialGuard !== false), '防串 IP 严格模式 ' + flag(strictNoFallback === true),
    'DoH ' + (dohState?.ok === true ? '已就绪' : dohState?.ok === false ? '失败' : '未探测'),
    'DoH 供应商 ' + choice(dohState?.provider ?? settings?.privacyProvider, ['auto', 'ali', 'cf']),
    'DoH 错误类别 ' + choice(dohState?.errorCode, ['NONE', 'CONFIG', 'UNREACHABLE', 'NO_NETWORK', 'CAPTIVE', 'CANCELLED']),
    '系统代理已应用 ' + flag(proxyInfo?.enabled), '最近错误 ' + (lastError || status?.lastError ? '有记录' : '无记录')
  ].join('\n');
}

module.exports = { exportRedactedDiagnostics };
