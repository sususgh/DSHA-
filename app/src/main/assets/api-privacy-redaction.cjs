'use strict';

// DSHA opt-in privacy filter for JSON text sent through the DSH process global fetch.
// This is a best-effort local filter, not anonymization or end-to-end encryption.
const MAX_BODY_BYTES = 16 * 1024 * 1024;
const CHAT_KEYS = new Set(['messages', 'input', 'prompt', 'contents', 'system', 'instructions', 'conversation']);
const STRUCTURAL_KEYS = new Set([
  'model', 'role', 'type', 'id', 'tool_call_id', 'file_id', 'mime_type',
  'content_type', 'url', 'uri', 'image_url', 'detail', 'stream',
  'temperature', 'top_p', 'top_k', 'max_tokens', 'max_completion_tokens',
  'frequency_penalty', 'presence_penalty', 'seed', 'stop'
]);

const PHONE_RE = /(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d{9}(?!\d)/g;
const CN_ID_RE = /(?<!\d)\d{17}[\dXx](?!\d)/g;
const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const CARD_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;

function luhnValid(value) {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (doubleDigit) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function redactText(value) {
  if (typeof value !== 'string' || value.length === 0) return value;
  return value
    .replace(PHONE_RE, '[手机号]')
    .replace(CN_ID_RE, '[身份证号]')
    .replace(EMAIL_RE, '[邮箱]')
    .replace(CARD_RE, (candidate) => luhnValid(candidate) ? '[银行卡号]' : candidate);
}

function containsChatShape(value, depth = 0) {
  if (depth > 20 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some((item) => containsChatShape(item, depth + 1));
  for (const [key, child] of Object.entries(value)) {
    if (CHAT_KEYS.has(key.toLowerCase())) return true;
    if (containsChatShape(child, depth + 1)) return true;
  }
  return false;
}

function sanitizePayload(value) {
  let budget = 100000;
  function visit(current, key, depth) {
    budget -= 1;
    if (budget < 0 || depth > 32) throw new Error('DSHA_PRIVACY_REDACTION_COMPLEXITY_LIMIT');
    if (typeof current === 'string') {
      return STRUCTURAL_KEYS.has(String(key || '').toLowerCase()) ? current : redactText(current);
    }
    if (Array.isArray(current)) return current.map((item) => visit(item, '', depth + 1));
    if (current && typeof current === 'object') {
      const result = Object.create(null);
      for (const [childKey, child] of Object.entries(current)) {
        Object.defineProperty(result, childKey, {
          value: visit(child, childKey, depth + 1),
          enumerable: true,
          configurable: true,
          writable: true
        });
      }
      return result;
    }
    return current;
  }
  return visit(value, '', 0);
}

function isChatEndpoint(url) {
  try {
    const path = new URL(url).pathname;
    return /\/(?:chat\/completions|responses|messages|completions|generateContent)(?:\/|$)/i.test(path)
      || /:generateContent(?:\?|$)/i.test(url);
  } catch (_) {
    return false;
  }
}

function install() {
  if (process.env.DSHA_API_REDACTION !== '1') return;
  if (!process.argv.some((arg) => /@deepseek-ai\/dsh\/lib\/bin\.js$/.test(arg))) return;
  if (typeof globalThis.fetch !== 'function' || globalThis.fetch.__dshaPrivacyRedaction) return;

  const originalFetch = globalThis.fetch;
  const wrappedFetch = async function dshaPrivacyRedactedFetch(input, init) {
    const request = new Request(input, init);
    if (!['POST', 'PUT'].includes(request.method.toUpperCase())) {
      return originalFetch.call(this, request);
    }
    const routeIsChat = isChatEndpoint(request.url);
    const contentType = request.headers.get('content-type') || '';
    if (!/application\/(?:[\w.+-]*\+)?json\b/i.test(contentType)) {
      if (routeIsChat) throw new Error('DSHA_PRIVACY_REDACTION_UNSUPPORTED_CONTENT_TYPE');
      return originalFetch.call(this, request);
    }
    const declaredLength = Number(request.headers.get('content-length') || 0);
    if (declaredLength > MAX_BODY_BYTES) {
      if (routeIsChat) throw new Error('DSHA_PRIVACY_REDACTION_BODY_TOO_LARGE');
      return originalFetch.call(this, request);
    }
    const raw = await request.clone().text();
    if (Buffer.byteLength(raw, 'utf8') > MAX_BODY_BYTES) {
      if (routeIsChat) throw new Error('DSHA_PRIVACY_REDACTION_BODY_TOO_LARGE');
      return originalFetch.call(this, request);
    }

    let payload;
    try {
      payload = JSON.parse(raw);
    } catch (_) {
      if (routeIsChat) throw new Error('DSHA_PRIVACY_REDACTION_INVALID_JSON');
      return originalFetch.call(this, request);
    }
    const chatShape = containsChatShape(payload);
    if (!routeIsChat && !chatShape) return originalFetch.call(this, request);
    if (!chatShape) throw new Error('DSHA_PRIVACY_REDACTION_UNRECOGNIZED_CHAT_PAYLOAD');

    const sanitized = sanitizePayload(payload);
    const headers = new Headers(request.headers);
    headers.delete('content-length');
    const rewritten = new Request(request, { body: JSON.stringify(sanitized), headers });
    return originalFetch.call(this, rewritten);
  };
  Object.defineProperty(wrappedFetch, '__dshaPrivacyRedaction', { value: true });
  globalThis.fetch = wrappedFetch;
}

module.exports = { redactText, sanitizePayload, containsChatShape, isChatEndpoint };
install();
