'use strict';
const assert = require('node:assert/strict');
const {
  redactText,
  sanitizePayload,
  containsChatShape,
  isChatEndpoint
} = require('../app/src/main/assets/api-privacy-redaction.cjs');

const text = '手机号 13812345678，邮箱 test@example.com，证件 11010519491231002X';
const redacted = redactText(text);
assert.match(redacted, /\[手机号\]/);
assert.match(redacted, /\[邮箱\]/);
assert.match(redacted, /\[身份证号\]/);
assert.ok(!redacted.includes('13812345678'));
assert.ok(!redacted.includes('test@example.com'));
assert.ok(!redacted.includes('11010519491231002X'));

const payload = {
  model: 'vendor-model-v1',
  messages: [
    { role: 'user', content: '请联系我 13912345678 或 user@example.org' },
    { role: 'assistant', content: '收到' }
  ],
  metadata: { url: 'https://example.test/path', note: '身份证 11010519491231002X' }
};
const safe = sanitizePayload(payload);
assert.equal(safe.model, 'vendor-model-v1');
assert.equal(safe.messages[0].role, 'user');
assert.ok(safe.messages[0].content.includes('[手机号]'));
assert.ok(safe.messages[0].content.includes('[邮箱]'));
assert.ok(safe.metadata.note.includes('[身份证号]'));
assert.equal(payload.messages[0].content, '请联系我 13912345678 或 user@example.org');
assert.equal(safe.metadata.url, payload.metadata.url);

assert.equal(containsChatShape({ messages: [] }), true);
assert.equal(containsChatShape({ model: 'x', temperature: 0 }), false);
assert.equal(isChatEndpoint('https://api.example/v1/chat/completions'), true);
assert.equal(isChatEndpoint('https://api.example/v1/messages'), true);
assert.equal(isChatEndpoint('https://api.example/v1/models'), false);

console.log('API privacy redaction unit checks passed');
