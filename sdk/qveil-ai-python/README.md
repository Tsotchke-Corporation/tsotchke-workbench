# qveil-ai — Zero-Knowledge Post-Quantum Private AI SDK (Python)

Drop-in Python client for **Tsotchke Private AI (`api.tsotchke.ai/v1`)** using **RFC 9474 Blind Vouchers** (`X-QVeil-Voucher`) and **Zero-RSA Post-Quantum Merkle Vouchers** (`SHA3-256 + SLH-DSA + ML-DSA-87`).

- **Zero Identity Linkage:** Vouchers are blinded locally on your device before signing by `qveil-issuer`. Not even Tsotchke can link your payment or `$TSOTCHKE` stake to your prompts.
- **Zero-Data-Retention:** Strict `X-ZDR: 1` and RFC 8895 padded SSE streaming.
- **Funded by Stripe or Non-Custodial `$TSOTCHKE` Staking:** Lock `$TSOTCHKE` on Solana Mainnet (`3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`) via [pq.tsotchke.net/stake](https://pq.tsotchke.net/stake) to mint recurring monthly blind vouchers.

## Quickstart

```python
from qveil_ai import QVeilAIClient

client = QVeilAIClient(
    base_url="https://api.tsotchke.ai/v1",
    vouchers_path="qveil_vouchers.json",
)
resp = client.chat_completions(
    model="qwen4-35b-a3b",
    messages=[{"role": "user", "content": "Explain HQC-256 + ML-KEM-1024 hybrid KEMs."}],
)
print(resp["choices"][0]["message"]["content"])
```
