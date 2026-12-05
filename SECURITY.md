# Security Policy

## Reporting a Vulnerability

Please report smart-contract or cryptographic verification vulnerabilities privately rather than opening a public GitHub issue.

- **Email:** sparkysolutions10@gmail.com
- **Subject prefix:** `[SECURITY] soroban-inference-escrow Vulnerability Report`
- **Response target:** Acknowledgment within 48 hours and triage update within 7 business days.

Please include reproduction steps (for example failing `cargo test` cases or Soroban transaction simulation traces), affected entrypoints in `src/lib.rs`, and potential impact.

## Supported Scope

- `InferenceEscrowContract` Ed25519 signature settlement (`settle_inference`), replay/state transitions (`EscrowStatus`), deadline refunds (`refund_inference`), and SEP-41 SAC escrow transfers (`src/lib.rs`).
