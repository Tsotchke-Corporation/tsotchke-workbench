'use strict';

const fs = require('node:fs');

/**
 * QVeilVoucherWallet manages local unspent RFC 9474 blind vouchers and atomically
 * pops one voucher per Zero-Knowledge inference call to api.tsotchke.ai/v1.
 */
class QVeilVoucherWallet {
  constructor(voucherFile) {
    this.voucherFile = voucherFile;
    const raw = JSON.parse(fs.readFileSync(voucherFile, 'utf8'));
    this.vouchers = Array.isArray(raw) ? raw : [raw];
  }

  remaining() {
    return this.vouchers.length;
  }

  popHeaderValue() {
    if (!this.vouchers.length) {
      throw new Error(
        `No unspent Q-Veil blind vouchers left in ${this.voucherFile}. Mint fresh vouchers at https://issuer.tsotchke.net`
      );
    }
    const v = this.vouchers.shift();
    const tmp = `${this.voucherFile}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.vouchers, null, 2), 'utf8');
    fs.renameSync(tmp, this.voucherFile);
    return Buffer.from(JSON.stringify(v), 'utf8').toString('base64');
  }
}

function parsePaddedSseLine(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line || line.startsWith(':') || !line.startsWith('data:')) return null;
  const payload = line.slice(5).trim();
  if (payload === '[DONE]') return { done: true };
  return JSON.parse(payload);
}

/**
 * 1-Line Zero-Knowledge Private AI Client for api.tsotchke.ai/v1 (Mothra).
 */
class QVeilAI {
  constructor({ voucherFile, baseUrl = 'https://api.tsotchke.ai/v1' }) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.wallet = new QVeilVoucherWallet(voucherFile);
  }

  async chatComplete({ messages, model = 'selenite-qwen4-35b-a3b-abliterated-facet', maxTokens = 512, temperature = 0.7 }) {
    const voucherB64 = this.wallet.popHeaderValue();
    const res = await fetch(`${this.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-QVeil-Voucher': voucherB64,
      },
      body: JSON.stringify({ model, messages, max_tokens: maxTokens, temperature, stream: false }),
    });
    if (!res.ok) {
      throw new Error(`QVeilAI HTTP ${res.status}: ${await res.text()}`);
    }
    return res.json();
  }

  async *chatStream({ messages, model = 'selenite-qwen4-35b-a3b-abliterated-facet', maxTokens = 512, temperature = 0.7 }) {
    const voucherB64 = this.wallet.popHeaderValue();
    const res = await fetch(`${this.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
        'X-QVeil-Voucher': voucherB64,
      },
      body: JSON.stringify({ model, messages, max_tokens: maxTokens, temperature, stream: true }),
    });
    if (!res.ok) {
      throw new Error(`QVeilAI Stream HTTP ${res.status}: ${await res.text()}`);
    }
    // True incremental chunk-by-chunk SSE streaming (zero full-response buffering)
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';
      for (const line of lines) {
        const parsed = parsePaddedSseLine(line);
        if (!parsed) continue;
        if (parsed.done) return;
        yield parsed;
      }
    }
    if (buffer.trim()) {
      const parsed = parsePaddedSseLine(buffer);
      if (parsed && !parsed.done) yield parsed;
    }
  }
}

module.exports = { QVeilAI, QVeilVoucherWallet, parsePaddedSseLine };
