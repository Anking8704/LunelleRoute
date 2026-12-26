'use strict';

// AI 与高风控站点的域名集合。exact 精确匹配主域，suffix 覆盖其静态资源/CDN 等子域。
// 这些清单只描述域名，不含任何策略动作，便于在不同 profile 中复用。
const GEMINI_EXACT_DOMAINS = Object.freeze([
  'gemini.google.com',
  'bard.google.com',
  'generativelanguage.googleapis.com',
  'alkalimakersuite-pa.clients6.google.com',
  'proactivebackend-pa.googleapis.com',
  'robinfrontend-pa.googleapis.com',
  'assistant-s3-pa.googleapis.com',
  'geller-pa.googleapis.com',
  'aistudio.google.com',
  'makersuite.google.com',
  'ai.google.dev',
  'deepmind.google',
  'deepmind.com'
]);

// Google Antigravity (IDE / CLI / language_server / Cloud Code Assist) 核心域名与 Windows 进程。
const ANTIGRAVITY_EXACT_DOMAINS = Object.freeze([
  'cloudcode-pa.googleapis.com',
  'daily-cloudcode-pa.googleapis.com',
  'autopush-cloudcode-pa.googleapis.com',
  'staging-cloudcode-pa.googleapis.com',
  'daily-cloudcode-pa.sandbox.googleapis.com',
  'cloudcode-pa.sandbox.googleapis.com',
  'autopush-cloudcode-pa.sandbox.googleapis.com',
  'cloudaicompanion.googleapis.com',
  'aicode.googleapis.com',
  'aiplatform.googleapis.com',
  'aisandbox-pa.googleapis.com',
  'antigravity-cli-auto-updater-974169037036.us-central1.run.app',
  'antigravity-hub-auto-updater-974169037036.us-central1.run.app',
  'antigravity-auto-updater-974169037036.us-central1.run.app'
]);

const ANTIGRAVITY_SUFFIX_DOMAINS = Object.freeze([
  'antigravity.google',
  'antigravity.google.com',
  'antigravity-unleash.goog',
  'antigravity.com',
  'businessaicode.googleapis.com'
]);

const ANTIGRAVITY_PROCESSES = Object.freeze([
  'Antigravity.exe',
  'antigravity.exe',
  'language_server_windows_x64.exe',
  'language_server.exe',
  'agy.exe',
  'antigravity-acp.exe'
]);

const AI_PRESETS = Object.freeze({
  gemini: Object.freeze({ id: 'gemini', label: 'Gemini', exact: GEMINI_EXACT_DOMAINS, suffix: Object.freeze([]), processes: Object.freeze([]) }),
  antigravity: Object.freeze({
    id: 'antigravity',
    label: '反重力 Antigravity',
    exact: ANTIGRAVITY_EXACT_DOMAINS,
    suffix: ANTIGRAVITY_SUFFIX_DOMAINS,
    processes: ANTIGRAVITY_PROCESSES
  }),
  chatgpt: Object.freeze({
    id: 'chatgpt',
    label: 'ChatGPT',
    exact: Object.freeze(['chatgpt.com', 'chat.openai.com', 'api.openai.com', 'auth0.openai.com', 'cdn.oaistatic.com']),
    suffix: Object.freeze(['oaistatic.com', 'oaiusercontent.com']),
    processes: Object.freeze([])
  }),
  claude: Object.freeze({
    id: 'claude',
    label: 'Claude',
    exact: Object.freeze(['claude.ai', 'api.anthropic.com', 'console.anthropic.com']),
    suffix: Object.freeze(['anthropic.com']),
    processes: Object.freeze([])
  })
});

const PRESET_KEYS = Object.keys(AI_PRESETS);
// 字符串输入按逗号/中文逗号/分号/空格切分。刻意不把换行当作分隔符：
// 正常粘贴不会出现换行，出现换行往往意味着整段规则被贴了进来，应当判为非法。
const SEPARATORS = /[,\uFF0C;\uFF1B \t]+/;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const FORBIDDEN_IN_TOKEN = /[,\uFF0C;\uFF1B*[\]@\\]/;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const NUMERIC = /^\d+$/;

function array(value) {
  if (Array.isArray(value)) return value;
  return value === undefined || value === null ? [] : [value];
}

// 把一条用户输入解析成主机名；任何可疑形态一律返回 null，交由调用方归入 invalid。
function toHostname(token) {
  if (typeof token !== 'string') return null;
  let text = token.trim();
  if (!text || CONTROL_CHARS.test(text)) return null;

  if (text.includes('://')) {
    try {
      text = new URL(text).hostname;
    } catch {
      return null;
    }
  } else {
    text = text.replace(/^\/\//, '');
    const cut = text.search(/[/?#]/);
    if (cut >= 0) text = text.slice(0, cut);
    text = text.replace(/:\d+$/, '');
  }

  text = text.replace(/^\*\./, '').replace(/^\.+/, '').toLowerCase();
  if (!text || text.length > 253) return null;
  if (FORBIDDEN_IN_TOKEN.test(text)) return null;
  if (text.includes(':') || IPV4.test(text)) return null;
  if (!text.includes('.')) return null;

  const labels = text.split('.');
  if (!labels.every(label => LABEL.test(label))) return null;
  // 纯数字 TLD（如 10.0.0.1 的变体）不是合法域名，也避免把内网地址当域名写进规则。
  const tld = labels[labels.length - 1];
  if (NUMERIC.test(tld)) return null;
  return text;
}

function normalizeCustomDomains(input) {
  const valid = new Set();
  const invalid = new Set();
  const list = Array.isArray(input);
  for (const item of array(input)) {
    if (typeof item !== 'string') {
      invalid.add(String(item));
      continue;
    }
    // 字符串整体来自一次粘贴，允许分隔符；数组元素是一条独立域名，出现换行或
    // 逗号说明它其实是整段规则，整条判为非法，避免拆分后把注入片段当域名收下。
    if (CONTROL_CHARS.test(item) || (list && /[,\uFF0C;\uFF1B]/.test(item))) {
      const bad = item.trim();
      if (bad) invalid.add(bad);
      continue;
    }
    for (const raw of (list ? [item] : item.split(SEPARATORS))) {
      const token = raw.trim();
      if (!token) continue;
      const host = toHostname(token);
      if (host) valid.add(host);
      else invalid.add(token);
    }
  }
  return { valid: [...valid].sort(), invalid: [...invalid].sort() };
}

function buildLoopbackSafeProcessRule(procName, action) {
  // Never intercept local 127.0.0.0/8 or ::1 IPC between Antigravity IDE and language_server.
  return 'AND,((PROCESS-NAME,' + procName + '),(NOT,((IP-CIDR,127.0.0.0/8,no-resolve))),(NOT,((IP-CIDR6,::1/128,no-resolve)))),' + action;
}

function buildAntigravityRules(target) {
  return buildAiChainRules({ aiPresets: ['antigravity'], customDomains: [], target });
}

function buildAiChainRules({ aiPresets = ['gemini'], customDomains = [], target } = {}) {
  if (typeof target !== 'string' || !target.trim() || CONTROL_CHARS.test(target) || /[,\uFF0C;\uFF1B]/.test(target)) {
    throw Error('请选择有效的分流目标策略。');
  }
  const action = target.trim();

  const requested = array(aiPresets).filter(key => typeof key === 'string');
  const keys = [...new Set(requested.filter(key => PRESET_KEYS.includes(key)))];
  // 白名单之外的值全部忽略；一个都不剩时回退到 Gemini，避免生成空的规则段。
  const selected = keys.length ? keys : ['gemini'];

  const rules = new Set();
  for (const key of selected) {
    const preset = AI_PRESETS[key];
    for (const host of preset.exact) rules.add('DOMAIN,' + host + ',' + action);
    for (const host of preset.suffix) rules.add('DOMAIN-SUFFIX,' + host + ',' + action);
    for (const proc of (preset.processes || [])) rules.add(buildLoopbackSafeProcessRule(proc, action));
  }
  for (const host of normalizeCustomDomains(customDomains).valid) {
    rules.add('DOMAIN-SUFFIX,' + host + ',' + action);
  }
  return [...rules];
}

// 关键字的权重：专线/落地类强特征权重 2，地区名权重 1，便于"香港家宽"这类
// 同时含中转与落地特征的节点落到更具体的出口角色上。
const ENTRY_TERMS = [
  ['iplc', 2], ['iepl', 2], ['专线', 2], ['中转', 2], ['cn2', 2], ['bgp', 2],
  ['高速', 1],
  ['香港', 1], ['hk', 1], ['新加坡', 1], ['sg', 1], ['日本', 1], ['jp', 1],
  ['台湾', 1], ['tw', 1], ['韩国', 1], ['kr', 1]
];
const EXIT_TERMS = [
  ['家宽', 2], ['住宅', 2], ['原生', 2], ['静态', 2], ['isp', 2],
  ['纯净', 2], ['解锁', 2], ['落地', 2], ['ai', 2], ['gpt', 2], ['gemini', 2], ['claude', 2],
  ['美国', 1], ['us', 1], ['英国', 1], ['uk', 1]
];

function score(name, terms) {
  let total = 0;
  for (const [term, weight] of terms) {
    // ASCII 缩写（us/sg/ai...）要求两侧不是字母数字，避免 network 命中 tw、plus 命中 us。
    const pattern = /^[a-z0-9]+$/.test(term)
      ? new RegExp('(?:^|[^a-z0-9])' + term + '(?![a-z0-9])')
      : null;
    const hit = pattern ? pattern.test(name) : name.includes(term);
    if (hit) total += weight;
  }
  return total;
}

const information = /剩余流量|流量剩余|套餐到期|到期时间|过期时间|过滤掉|重置|官网|网址|公告|traffic|expir(?:e|y|ation)|reset\s*date/i;
const isInformationNode = name => typeof name === 'string' && information.test(name);
const isResidentialProxy = node => ['socks5', 'http', 'https'].includes(node?.type) ||
  /住宅|家宽|双线ISP|IPRoyal|residential|(?:^|[^a-z])ISP(?![a-z])/i.test(node?.name ?? '');

function recommendChainRole(nodeName) {
  if (isInformationNode(nodeName)) return '';
  if (typeof nodeName !== 'string') return '';
  const name = nodeName.toLowerCase();
  if (!name.trim()) return '';
  const entry = score(name, ENTRY_TERMS);
  const exit = score(name, EXIT_TERMS);
  if (entry === exit) return '';
  return entry > exit ? 'entry' : 'exit';
}

module.exports = {
  GEMINI_EXACT_DOMAINS,
  ANTIGRAVITY_EXACT_DOMAINS,
  ANTIGRAVITY_SUFFIX_DOMAINS,
  ANTIGRAVITY_PROCESSES,
  AI_PRESETS,
  normalizeCustomDomains,
  buildAiChainRules,
  buildAntigravityRules,
  recommendChainRole, isInformationNode, isResidentialProxy,
};
