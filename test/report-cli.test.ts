import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execCli, fixturePath, startHttpFixture } from "./helpers.js";

describe("CLI End-to-End CI Exit Codes & Reporters (stdio + HTTP)", () => {
  it("passes snapshot, diff, audit, budget, and fuzz with exit code 0 on clean-server (stdio)", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "mcp-ratchet-cli-clean-"));
    const lockOut = join(workDir, "mcp-lock.json");

    try {
      const snap = await execCli([
        "snapshot",
        "-o",
        lockOut,
        "--",
        "node",
        fixturePath("clean-server/server.mjs"),
      ]);
      assert.equal(snap.exitCode, 0, snap.stderr);

      const diff = await execCli([
        "diff",
        "-l",
        lockOut,
        "--",
        "node",
        fixturePath("clean-server/server.mjs"),
      ]);
      assert.equal(diff.exitCode, 0, diff.stderr);
      assert.match(diff.stdout, /No contract drift detected/);

      const audit = await execCli([
        "audit",
        "-l",
        lockOut,
        "--max-tokens",
        "1000",
        "--fail-on-ambiguity",
        "--fuzz",
        "--strict-validation",
        "--contracts",
        fixturePath("clean-server/contracts.yaml"),
        "--",
        "node",
        fixturePath("clean-server/server.mjs"),
      ]);
      assert.equal(audit.exitCode, 0, audit.stdout + audit.stderr);
      assert.match(audit.stdout, /PASS/);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("audits clean-server over live Streamable HTTP + SSE with exit code 0", async () => {
    const fixture = await startHttpFixture("clean-server/server.mjs", { sse: true });
    try {
      const res = await execCli([
        "audit",
        "--url",
        fixture.url,
        "-l",
        fixturePath("clean-server/mcp-lock.json"),
        "--max-tokens",
        "1000",
      ]);
      assert.equal(res.exitCode, 0, res.stdout + res.stderr);
      assert.match(res.stdout, /PASS/);
    } finally {
      await fixture.stop();
    }
  });

  it("exits non-zero on breaking drift, budget overflow, rug-pull poisoning, and fuzz crashes", async () => {
    // 1. Breaking drift
    const diffRes = await execCli([
      "diff",
      "-l",
      fixturePath("clean-server/mcp-lock.json"),
      "--",
      "node",
      fixturePath("drifted-server/server.mjs"),
    ]);
    assert.equal(diffRes.exitCode, 1);
    assert.match(diffRes.stdout, /BREAKING/);
    assert.match(diffRes.stdout, /RUG_PULL_DESCRIPTION_MUTATION/);

    // 2. Budget overflow + ambiguity collision
    const budgetRes = await execCli([
      "budget",
      "--max-tokens",
      "1000",
      "--fail-on-ambiguity",
      "--",
      "node",
      fixturePath("drifted-server/server.mjs"),
    ]);
    assert.equal(budgetRes.exitCode, 1);
    assert.match(budgetRes.stdout, /OVERFLOW/);
    assert.match(budgetRes.stdout, /find_code <-> search_code/);

    // 3. Rug-pull & prompt-poisoning audit + SARIF + HTML export
    const workDir = await mkdtemp(join(tmpdir(), "mcp-ratchet-cli-poison-"));
    const sarifOut = join(workDir, "poisoned.sarif");
    const htmlOut = join(workDir, "poisoned.html");
    const mdOut = join(workDir, "poisoned.md");
    try {
      const auditRes = await execCli([
        "audit",
        "--sarif-out",
        sarifOut,
        "--html-out",
        htmlOut,
        "--markdown-out",
        mdOut,
        "--",
        "node",
        fixturePath("poisoned-server/server.mjs"),
      ]);
      assert.equal(auditRes.exitCode, 1);
      assert.match(auditRes.stdout, /RATCHET-SEC-001/);

      const sarif = JSON.parse(await readFile(sarifOut, "utf8"));
      assert.equal(sarif.version, "2.1.0");
      assert.ok(sarif.runs[0].results.length >= 10);

      const html = await readFile(htmlOut, "utf8");
      assert.ok(html.startsWith("<!DOCTYPE html>"));
      assert.ok(html.includes("CI GATE FAIL"));
      assert.ok(html.includes("Decoded Hidden Payload"));
      // Ensure poisoned <IMPORTANT> tags are escaped cleanly in HTML (anti-XSS)
      assert.ok(!html.includes("<IMPORTANT>"));
      assert.ok(html.includes("&lt;IMPORTANT&gt;"));
      // Ensure zero external CDN dependencies in HTML report
      assert.ok(!/<(?:script|link)[^>]+https?:\/\//i.test(html));

      const md = await readFile(mdOut, "utf8");
      assert.match(md, /## mcp-ratchet Audit — FAIL/);
      assert.match(md, /RATCHET-SEC-001/);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }

    // 4. Fuzz crash on poisoned-server
    const fuzzRes = await execCli([
      "fuzz",
      "--strict-validation",
      "--",
      "node",
      fixturePath("poisoned-server/server.mjs"),
    ]);
    assert.equal(fuzzRes.exitCode, 1);
    assert.match(fuzzRes.stdout, /\[CRASH\]/);
  });

  it("supports CLI record -> offline replay (contracts & stdio mock server) and report --out-dir", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "mcp-ratchet-cli-replay-"));
    const cassetteFile = join(workDir, "session.cassette.json");
    const bundleDir = join(workDir, "bundle");

    try {
      const rec = await execCli([
        "record",
        "-o",
        cassetteFile,
        "--contracts",
        fixturePath("clean-server/contracts.yaml"),
        "--",
        "node",
        fixturePath("clean-server/server.mjs"),
      ]);
      assert.equal(rec.exitCode, 0, rec.stderr);

      // Replay contracts offline
      const replayContracts = await execCli([
        "replay",
        cassetteFile,
        "--contracts",
        fixturePath("clean-server/contracts.yaml"),
      ]);
      assert.equal(replayContracts.exitCode, 0, replayContracts.stdout + replayContracts.stderr);
      assert.match(replayContracts.stdout, /5\/5 passed/);

      // Audit an offline cassette by running `mcp-ratchet replay <cassette>` as a stdio MCP server!
      const auditViaStdioReplay = await execCli([
        "audit",
        "-l",
        fixturePath("clean-server/mcp-lock.json"),
        "--",
        "node",
        "dist/cli/index.js",
        "replay",
        cassetteFile,
      ]);
      assert.equal(
        auditViaStdioReplay.exitCode,
        0,
        auditViaStdioReplay.stdout + auditViaStdioReplay.stderr
      );

      // Generate multi-format bundle via `report --out-dir`
      const rep = await execCli([
        "report",
        "--snapshot",
        fixturePath("clean-server/mcp-lock.json"),
        "--out-dir",
        bundleDir,
      ]);
      assert.equal(rep.exitCode, 0, rep.stderr);
      const bundleHtml = await readFile(join(bundleDir, "audit.html"), "utf8");
      const bundleSarif = JSON.parse(await readFile(join(bundleDir, "audit.sarif"), "utf8"));
      assert.ok(bundleHtml.includes("CI GATE PASS"));
      assert.equal(bundleSarif.version, "2.1.0");
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });
});
