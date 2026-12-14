# Contributing to mcp-ratchet

Thank you for your interest in contributing to `mcp-ratchet`. Contributions that strengthen MCP contract stability, rug-pull detection accuracy, context-budget estimation, or protocol compatibility are welcome.

## Development Setup

Requirements:
- Node.js 22+ (tested on Node 24)
- npm 10+

```bash
git clone https://github.com/luoyeETH/mcp-ratchet.git
cd mcp-ratchet
npm ci
npm run typecheck
npm run build
npm test
```

## Project Layout

```text
src/
  transport/   JSON-RPC 2.0 MCP clients (stdio + Streamable HTTP / SSE)
  lockfile/    Canonical schema normalizer, SHA-256 snapshotter, semver differ
  security/    Static rug-pull, prompt-poisoning & invisible Unicode scanner
  budget/      BPE-calibrated token estimator & confusable-tool similarity auditor
  cassette/    JSON-RPC recorder, offline replay servers, contracts & boundary fuzzer
  report/      Terminal ANSI, PR Markdown, JSON, SARIF 2.1.0 & single-file HTML reporters
  cli/         Zero-dependency CLI router & exit-code orchestration
fixtures/      Runnable clean, drifted, and poisoned local MCP reference servers
test/          node:test unit & E2E suites covering stdio and Streamable HTTP
```

## Coding Standards

1. **Strict TypeScript ESM**: Keep `strict: true` and `noUncheckedIndexedAccess: true` clean with zero `any` escapes where avoidable.
2. **Zero LLM calls & lean runtime deps**: Every gate must remain 100% deterministic, offline-capable, and free of external API keys.
3. **False-positive discipline**: Any new security rule in `src/security/rules.ts` must include:
   - A dedicated `RATCHET-SEC-XXX` rule definition with CWE mapping and remediation guidance.
   - Positive test coverage in `test/security.test.ts`.
   - Zero false positives against `fixtures/clean-server/server.mjs`.
4. **Conventional Commits**: Use clear commit prefixes (`feat(security): ...`, `fix(transport): ...`, `test: ...`, `docs: ...`).

## Pull Request Checklist

- [ ] `npm run typecheck` passes on a clean tree (`npm run clean && npm run typecheck`)
- [ ] `npm run build` succeeds cleanly
- [ ] `npm test` passes all unit and E2E suites
- [ ] New CLI flags or rules are documented in `README.md` and `src/cli/commands.ts`
