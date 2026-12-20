# @tsotchke/qveil-ai — Zero-Knowledge Post-Quantum Private AI SDK (JS/TS)

Zero-dependency JavaScript/TypeScript SDK for **Tsotchke Private AI (`api.tsotchke.ai/v1`)** with atomic RFC 9474 blind-voucher rotation (`X-QVeil-Voucher`) and incremental SSE streaming.

- **Zero Identity Linkage:** Blinding happens locally in your browser or Node runtime.
- **Dual-Rail Funded:** Stripe Checkout or non-custodial Solana Mainnet `$TSOTCHKE` Compute Stake (`3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`) via [pq.tsotchke.net/stake](https://pq.tsotchke.net/stake).

## Quickstart

```js
import { QVeilAIClient } from '@tsotchke/qveil-ai';

const client = new QVeilAIClient({
  baseUrl: 'https://api.tsotchke.ai/v1',
  vouchers: [/* unblinded AccessVoucher objects */],
});

for await (const delta of client.streamChat({
  model: 'qwen4-35b-a3b',
  messages: [{ role: 'user', content: 'Hello from Zero-Knowledge Private AI.' }],
})) {
  process.stdout.write(delta);
}
```
