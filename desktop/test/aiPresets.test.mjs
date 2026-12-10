import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  GEMINI_EXACT_DOMAINS,
  AI_PRESETS,
  normalizeCustomDomains,
  buildAiChainRules,
  recommendChainRole
} = require('../src/core/aiPresets.js');

const GEMINI = [
  'gemini.google.com', 'bard.google.com', 'generativelanguage.googleapis.com',
  'alkalimakersuite-pa.clients6.google.com', 'proactivebackend-pa.googleapis.com',
  'robinfrontend-pa.googleapis.com', 'assistant-s3-pa.googleapis.com',
  'geller-pa.googleapis.com', 'aistudio.google.com', 'makersuite.google.com',
  'ai.google.dev', 'deepmind.google', 'deepmind.com'
];

test('gemini preset keeps exactly the 13 exact domains', () => {
  assert.deepEqual([...GEMINI_EXACT_DOMAINS], GEMINI);
  assert.equal(GEMINI_EXACT_DOMAINS.length, 13);
  assert.deepEqual(AI_PRESETS.gemini.exact, GEMINI_EXACT_DOMAINS);
  assert.deepEqual(AI_PRESETS.gemini.suffix, []);
  assert.deepEqual(Object.keys(AI_PRESETS), ['gemini', 'antigravity', 'chatgpt', 'claude']);
  const agRules = buildAiChainRules({ aiPresets: ['antigravity'], target: 'US' });
  assert.ok(agRules.includes('DOMAIN,daily-cloudcode-pa.googleapis.com,US'));
  assert.ok(agRules.includes('DOMAIN-SUFFIX,antigravity.google,US'));
  assert.ok(agRules.includes('AND,((PROCESS-NAME,language_server_windows_x64.exe),(NOT,((IP-CIDR,127.0.0.0/8,no-resolve))),(NOT,((IP-CIDR6,::1/128,no-resolve)))),US'));
  assert.ok(agRules.includes('AND,((PROCESS-NAME,Antigravity.exe),(NOT,((IP-CIDR,127.0.0.0/8,no-resolve))),(NOT,((IP-CIDR6,::1/128,no-resolve)))),US'));
});

test('buildAiChainRules emits one DOMAIN rule per Gemini host and defaults to gemini', () => {
  const rules = buildAiChainRules({ target: '链式落地' });
  assert.equal(rules.length, 13);
  assert.deepEqual(rules, GEMINI.map(host => 'DOMAIN,' + host + ',链式落地'));
  assert.deepEqual(buildAiChainRules({ target: 'X', aiPresets: ['bogus'] }).length, 13);
});

test('chatgpt and claude combine without duplicate rules', () => {
  const chatgpt = buildAiChainRules({ aiPresets: ['chatgpt'], target: 'T' });
  const claude = buildAiChainRules({ aiPresets: ['claude'], target: 'T' });
  assert.deepEqual(chatgpt, [
    'DOMAIN,chatgpt.com,T',
    'DOMAIN,chat.openai.com,T',
    'DOMAIN,api.openai.com,T',
    'DOMAIN,auth0.openai.com,T',
    'DOMAIN,cdn.oaistatic.com,T',
    'DOMAIN-SUFFIX,oaistatic.com,T',
    'DOMAIN-SUFFIX,oaiusercontent.com,T'
  ]);
  assert.deepEqual(claude, [
    'DOMAIN,claude.ai,T',
    'DOMAIN,api.anthropic.com,T',
    'DOMAIN,console.anthropic.com,T',
    'DOMAIN-SUFFIX,anthropic.com,T'
  ]);

  const combined = buildAiChainRules({
    aiPresets: ['chatgpt', 'claude', 'chatgpt'],
    customDomains: ['oaistatic.com', 'anthropic.com', 'https://chatgpt.com/x', 'TRAILING'],
    target: 'T'
  });
  assert.equal(combined.length, 12);
  assert.equal(new Set(combined).size, 12);
  // 自定义域名与预设重叠时不会新增规则，只会被清洗后去重。
  assert.equal(combined.filter(rule => rule === 'DOMAIN-SUFFIX,oaistatic.com,T').length, 1);
  assert.equal(combined.filter(rule => rule === 'DOMAIN-SUFFIX,anthropic.com,T').length, 1);
  // 粘贴的完整 URL 会被提取成主机名，作为后缀规则叠加在精确规则之外。
  assert.ok(combined.includes('DOMAIN-SUFFIX,chatgpt.com,T'));
});

test('normalizeCustomDomains extracts hosts from pasted URLs and wildcards', () => {
  assert.deepEqual(normalizeCustomDomains('https://Perplexity.AI/search?q=1').valid, ['perplexity.ai']);
  assert.deepEqual(normalizeCustomDomains('HTTP://user:pw@Example.com:8443/x').valid, ['example.com']);
  assert.deepEqual(normalizeCustomDomains('*.Foo.com').valid, ['foo.com']);
  assert.deepEqual(normalizeCustomDomains('.bar.io').valid, ['bar.io']);
  assert.deepEqual(normalizeCustomDomains('perplexity.ai/search?q=1').valid, ['perplexity.ai']);
  // 主机名后带端口是常见粘贴形态，端口会被剥离而不是判为非法。
  assert.deepEqual(normalizeCustomDomains('a.com:8443').valid, ['a.com']);
  assert.deepEqual(normalizeCustomDomains('chatgpt.com ; claude.ai，api.anthropic.com').valid,
    ['api.anthropic.com', 'chatgpt.com', 'claude.ai']);
  assert.deepEqual(normalizeCustomDomains(['B.com', 'a.com', 'b.com']).valid, ['a.com', 'b.com']);
});

test('normalizeCustomDomains rejects injection and malformed input', () => {
  const comma = normalizeCustomDomains('evil.com,MATCH,DIRECT');
  assert.deepEqual(comma.valid, ['evil.com']);
  assert.deepEqual(comma.invalid, ['DIRECT', 'MATCH']);

  const newline = normalizeCustomDomains('good.com\nbad.com');
  assert.deepEqual(newline.valid, []);
  assert.deepEqual(newline.invalid, ['good.com\nbad.com']);

  const crlf = normalizeCustomDomains(['a.com\r\nDOMAIN-SUFFIX,evil.com,DIRECT']);
  assert.deepEqual(crlf.valid, []);
  assert.equal(crlf.invalid.length, 1);

  // 数组元素是一条独立域名，出现逗号即视为整段规则被误贴，整条归入 invalid。
  const arrayComma = normalizeCustomDomains(['evil.com,DIRECT', 'ok.example']);
  assert.deepEqual(arrayComma.valid, ['ok.example']);
  assert.deepEqual(arrayComma.invalid, ['evil.com,DIRECT']);

  for (const bad of ['1.2.3.4', '10.0.0.0/8', '1.2.3.4:443', '::1', '[::1]', 'a_b.com', '-bad.com', 'bad-.com',
    'bad..com', 'nodot', '*', '*.com', 'localhost', 'x'.repeat(64) + '.com']) {
    const { valid, invalid } = normalizeCustomDomains(bad);
    assert.deepEqual(valid, [], bad);
    assert.deepEqual(invalid, [bad], bad);
  }

  assert.deepEqual(normalizeCustomDomains([], undefined).valid, []);
});

test('injected custom domains never reach the generated rules', () => {
  const rules = buildAiChainRules({
    aiPresets: ['claude'],
    customDomains: ['evil.com,DIRECT', 'a.com\nb.com', '1.2.3.4', 'ok.example'],
    target: 'T'
  });
  assert.equal(rules.length, 5);
  assert.ok(rules.every(rule => rule.split(',').length === 3));
  assert.ok(rules.includes('DOMAIN-SUFFIX,ok.example,T'));
  assert.ok(rules.every(rule => !rule.includes('1.2.3.4') && !rule.includes('\n')));
});

test('buildAiChainRules rejects empty or injectable targets', () => {
  for (const target of [undefined, null, '', '  ', 42, 'A,B', 'A\nB']) {
    assert.throws(() => buildAiChainRules({ target }), /分流目标|有效的/, String(target));
  }
  assert.deepEqual(buildAiChainRules({ target: ' 链式落地 ', aiPresets: [] })[0], 'DOMAIN,gemini.google.com,链式落地');
});

test('recommendChainRole distinguishes relay and landing nodes', () => {
  assert.equal(recommendChainRole('香港 IEPL 中转'), 'entry');
  assert.equal(recommendChainRole('HK-01 高速'), 'entry');
  assert.equal(recommendChainRole('SG 专线 BGP'), 'entry');
  assert.equal(recommendChainRole('日本 CN2 GIA'), 'entry');
  assert.equal(recommendChainRole('US 家宽 原生 落地'), 'exit');
  assert.equal(recommendChainRole('旧金山 住宅 IP 纯净'), 'exit');
  assert.equal(recommendChainRole('英国 UK 静态 ISP'), 'exit');
  assert.equal(recommendChainRole('Claude 解锁'), 'exit');
  // 强特征优先于地区名：含"家宽"的香港节点仍应作为落地。
  assert.equal(recommendChainRole('香港 家宽'), 'exit');
  assert.equal(recommendChainRole('network'), '');
  assert.equal(recommendChainRole('plus'), '');
  assert.equal(recommendChainRole('普通节点'), '');
  assert.equal(recommendChainRole(''), '');
  assert.equal(recommendChainRole(undefined), '');
});
