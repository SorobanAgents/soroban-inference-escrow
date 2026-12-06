# soroban-inference-escrow

**Zero-Exposure Ed25519 Encrypted-Delivery AI Inference Escrow on Stellar Soroban (Protocol 30)**

When AI agents buy or sell inference/research outputs via naive hash-reveal escrows, submitting the raw preimage leaks paid proprietary data publicly onto the blockchain ledger. `soroban-inference-escrow` replaces public preimage exposure with **lightweight native Ed25519 verification** (no heavy ZK circuits required):

- **Encrypted Delivery, Zero Raw Leak (`settle_inference`):** Providers encrypt outputs off-chain and submit only the 32-byte `ciphertext_digest` + an Ed25519 signature over `prompt_hash || ciphertext_digest`.
- **Native Ledger Cryptographic Check:** Soroban executes `env.crypto().ed25519_verify(...)` against the provider's registered public key before releasing locked SEP-41 SAC funds.
- **Checks-Effects-Interactions & Replay Defense:** Marks escrow `Settled` prior to token transfer and rejects duplicate or tampered claims.
- **Timeout Recovery (`refund_inference`):** Clients reclaim 100% of locked tokens if the provider misses `deadline`.

## Live Stellar Testnet Verification

| Item | Proof / Link |
| :--- | :--- |
| **Testnet Contract ID** | [`CAYMWEJLIFOOR7JGQLECW7Y4LQRZAE3U2K43PJG4J6DNV4GKOMQUNY7C`](https://stellar.expert/explorer/testnet/contract/CAYMWEJLIFOOR7JGQLECW7Y4LQRZAE3U2K43PJG4J6DNV4GKOMQUNY7C) |
| **Settlement Token (Native XLM SAC)** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| **Lock Inference Escrow Tx** | [`745fb40b...`](https://stellar.expert/explorer/testnet/tx/745fb40b48f50118cf6cb0a3f9aedab18245f48a5ac4752d37a2400a0c68d9c9) |
| **Ed25519 Verified Settlement Tx** | [`acb511dd...`](https://stellar.expert/explorer/testnet/tx/acb511dd400e46c61c4776d431522fe1e086a5e69599d9b39f0327cce6ae0032) |

## Quickstart & Tests

```bash
cargo test
cargo build --target wasm32v1-none --release
```

6/6 Soroban Rust cryptographic verification, tamper-rejection, and refund tests passing (`soroban-sdk v27.0.2`).

## Community & Support

- **Discord (`Sparky SorobanAgents`):** [https://discord.gg/NJKWyQ97AV](https://discord.gg/NJKWyQ97AV) (`#inference-escrow`, `#wave-issues`, `#dev-help`)

## License

MIT — SparkyPunk (`SorobanAgents`)
