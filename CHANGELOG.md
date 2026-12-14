# Changelog

All notable changes to `mcp-ratchet` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-15

### Added
- **MCP Transports (`src/transport/`)**: Full JSON-RPC 2.0 MCP client supporting local `stdio` subprocesses and remote **Streamable HTTP / SSE** (`text/event-stream`, `Mcp-Session-Id` tracking, session teardown, pagination).
- **Contract Lockfile & Semantic Differ (`src/lockfile/`)**: Deterministic schema canonicalizer, per-tool structural vs. description SHA-256 fingerprinting, `mcp-lock.json` snapshot generator & tamper verifier, and semantic breaking-change differ (`BREAKING`, `SUSPICIOUS` rug-pull detection, `MINOR`, `PATCH`).
- **Static Rug-Pull & Prompt-Poisoning Scanner (`src/security/`)**: 9 detection rules (`RATCHET-SEC-001`–`RATCHET-SEC-009`) covering Unicode Tag smuggling with payload decoding (`U+E0000..U+E007F`), Trojan Source bidi overrides, zero-width steganography, instruction-override directives, cross-tool shadowing, credential harvesting, covert exfiltration beacons, user concealment, side-channel parameters, excessive schema permissions, and deceptive `readOnlyHint` mismatches.
- **Context-Tax Budget & Ambiguity Auditor (`src/budget/`)**: Deterministic BPE-calibrated token estimator, per-tool token share breakdown, context-window tax percentages (8k/32k/128k/200k), `--max-tokens` / `--max-tool-tokens` gates, and lexical/trigram/schema confusable-tool collision detector.
- **Cassette Recorder, Offline Replayer, Contracts & Fuzzer (`src/cassette/`)**: Deterministic JSON-RPC cassette recording and offline replay (in-process, standalone `stdio`, and Streamable HTTP/SSE mock server), declarative YAML/JSON contract test runner, and seeded JSON Schema boundary fuzzer (missing required, wrong types, boundary strings/numbers, enum violations, prototype pollution, extra fields).
- **Multi-Format Reporters (`src/report/`)**: ANSI terminal tables, GitHub PR Markdown summaries, JSON, OASIS **SARIF 2.1.0** for GitHub Code Scanning, and a self-contained dark-mode single-file interactive HTML audit dashboard.
- **CLI & CI Integration (`src/cli/`, `action.yml`)**: Full `mcp-ratchet` CLI (`snapshot`, `diff`, `audit`, `budget`, `fuzz`, `record`, `replay`, `report`) with CI exit codes, reusable GitHub Action template, and 3 runnable reference MCP fixtures (`clean-server`, `drifted-server`, `poisoned-server`).
