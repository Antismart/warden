# Warden

**On-chain enforced spending limits for AI agents on CKB.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CKB Testnet](https://img.shields.io/badge/CKB-Testnet-green.svg)](https://pudge.explorer.nervos.org/)

Warden is a reusable SDK that lets any developer give an AI agent a scoped, on-chain-enforced spending mandate on [Nervos CKB](https://www.nervos.org/). The agent can transact autonomously -- daily limits, total caps, whitelists, and expiry are enforced by a CKB lock script. No trust required.

**[Full Documentation](docs/README.md)** | **[Architecture](docs/ARCHITECTURE.md)** | **[Policy Schema](docs/POLICY_SCHEMA.md)**

---

## Quick Start

```typescript
import { PolicyBuilder, createDelegatedWallet, AgentExecutor } from "warden-sdk";

// Define what the agent is allowed to do
const policy = new PolicyBuilder()
  .ownerLockHash(ownerHash)
  .agentPubkeyHash(agentHash)
  .dailyLimit(100n)          // 100 CKB per day
  .totalLimit(1000n)         // 1,000 CKB lifetime cap
  .expiresInDays(30)
  .build();

// Deploy a wallet cell with this policy
const wallet = await createDelegatedWallet(policy, ownerSigner, { network: "testnet" });

// The agent operates within its bounds -- the chain enforces the rest
const agent = new AgentExecutor(wallet, agentPrivateKey);
await agent.transfer(recipientAddress, 10n);
```

---

## Project Structure

```
warden/
  contracts/delegated-lock/   Rust lock script (compiled to RISC-V, runs on-chain)
  sdk/                        TypeScript SDK (warden-sdk package)
  demo/                       Claude-powered autonomous agent demo
  tests/                      Unit and integration tests
  docs/                       Documentation
    README.md                 Full API reference and guide
    ARCHITECTURE.md           Technical deep-dive
    POLICY_SCHEMA.md          Binary format specification
```

## Run the Demo

```bash
export ANTHROPIC_API_KEY=sk-ant-...
npm run demo
```

The demo connects the SDK to the Claude API. An AI agent receives natural language payment tasks and executes them autonomously within its policy limits.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Lock Script | Rust + ckb-std (RISC-V target) |
| SDK | TypeScript + @ckb-ccc/core |
| Agent Demo | Claude API (tool calling) |
| Tests | Vitest + CKB Testnet |

---

## License

[MIT](LICENSE)

---

*Built for the Claw & Order: CKB AI Agent Hackathon. Stack: Rust, TypeScript, CKB, Claude API.*
