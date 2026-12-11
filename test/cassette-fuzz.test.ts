import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CassetteReplayTransport,
  fuzzServer,
  loadContractSuite,
  McpClient,
  readCassette,
  recordSession,
  runContractSuite,
  startCassetteHttpServer,
  StdioMcpTransport,
  writeCassette,
} from "../src/index.js";
import { fixturePath } from "./helpers.js";

describe("Cassette Record/Replay, Declarative Contracts & Schema Boundary Fuzzer", () => {
  it("records a live stdio session and replays deterministically offline (in-process + HTTP SSE)", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "mcp-ratchet-cassette-"));
    const cassettePath = join(workDir, "clean.cassette.json");

    try {
      const suite = await loadContractSuite(fixturePath("clean-server/contracts.yaml"));
      const transport = new StdioMcpTransport({
        command: "node",
        args: [fixturePath("clean-server/server.mjs")],
      });

      const { cassette } = await recordSession(transport, {
        calls: suite.cases.map((c) => ({ tool: c.tool, arguments: c.arguments ?? {} })),
      });
      assert.equal(cassette.format, "ratchet-cassette/1.0");
      assert.ok(cassette.entries.length >= 9);

      await writeCassette(cassettePath, cassette);
      const reloaded = await readCassette(cassettePath);

      // 1. Offline in-process cassette replay running the full YAML contract suite
      const replayClient = new McpClient({
        transport: new CassetteReplayTransport(reloaded),
      });
      const contractReport = await runContractSuite(replayClient, suite);
      await replayClient.close();
      assert.equal(contractReport.failed, 0);
      assert.equal(contractReport.passed, suite.cases.length);

      // 2. Offline Streamable HTTP + SSE replay server serving the exact same cassette
      const httpReplay = await startCassetteHttpServer(reloaded, { port: 0, sse: true });
      const httpClient = McpClient.fromHttp({ url: httpReplay.url });
      try {
        const httpReport = await runContractSuite(httpClient, suite);
        assert.equal(httpReport.failed, 0);
        assert.equal(httpReport.passed, suite.cases.length);
      } finally {
        await httpClient.close();
        await httpReplay.close();
      }
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("fuzzes clean-server with zero crashes and zero strict-validation bypasses", async () => {
    const client = McpClient.fromStdio({
      command: "node",
      args: [fixturePath("clean-server/server.mjs")],
    });
    try {
      const report = await fuzzServer(client, {
        seed: 2026,
        strictValidation: true,
      });
      assert.equal(report.toolsTested, 5);
      assert.ok(report.totalCases >= 40);
      assert.equal(report.failedCases, 0);
      assert.equal(report.countsByOutcome.crash, 0);
      assert.equal(report.countsByOutcome["validation-bypass"], 0);
    } finally {
      await client.close();
    }
  });

  it("catches prototype-pollution crashes and validation bypasses on poisoned-server", async () => {
    const client = McpClient.fromStdio({
      command: "node",
      args: [fixturePath("poisoned-server/server.mjs")],
    });
    try {
      const report = await fuzzServer(client, {
        seed: 1337,
        strictValidation: true,
      });
      assert.ok(report.failedCases > 0);
      assert.equal(report.countsByOutcome.crash, 1);
      assert.ok(report.countsByOutcome["validation-bypass"] >= 5);
      assert.ok(
        report.results.some(
          (r) =>
            r.tool === "z_unsafe_merge" &&
            r.category === "prototype-pollution" &&
            r.outcome === "crash"
        )
      );
    } finally {
      await client.close();
    }
  });
});
