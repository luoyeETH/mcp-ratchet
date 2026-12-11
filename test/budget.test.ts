import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  auditBudget,
  captureSnapshot,
  estimateTokens,
  McpClient,
} from "../src/index.js";
import { fixturePath } from "./helpers.js";

describe("Context-Tax Budget & Tool Ambiguity Auditor", () => {
  it("estimates token counts deterministically across prose, JSON schemas, and Unicode", () => {
    const prose = "Reads UTF-8 text contents of a workspace file by relative path.";
    assert.equal(estimateTokens(prose), estimateTokens(prose));
    assert.ok(estimateTokens(prose) >= 10 && estimateTokens(prose) <= 22);
    assert.equal(estimateTokens(""), 0);
    assert.ok(estimateTokens("{\"type\":\"object\",\"required\":[\"path\"]}") >= 8);
    assert.ok(estimateTokens("中文工具描述测试") >= 8);
  });

  it("passes budget and ambiguity checks for clean-server", async () => {
    const client = McpClient.fromStdio({
      command: "node",
      args: [fixturePath("clean-server/server.mjs")],
    });
    try {
      const snapshot = await captureSnapshot(client);
      const budget = auditBudget(snapshot, {
        maxTokens: 1000,
        maxToolTokens: 250,
        failOnAmbiguity: true,
      });

      assert.equal(budget.withinBudget, true);
      assert.equal(budget.overflowTokens, 0);
      assert.equal(budget.ambiguousPairs.length, 0);
      assert.ok(budget.totalTokens > 200 && budget.totalTokens <= 1000);
      assert.ok(budget.contextWindowShares.window128k > 0);
    } finally {
      await client.close();
    }
  });

  it("fails budget gate and flags duplicate/confusable tool pairs on drifted-server", async () => {
    const client = McpClient.fromStdio({
      command: "node",
      args: [fixturePath("drifted-server/server.mjs")],
    });
    try {
      const snapshot = await captureSnapshot(client);
      const budget = auditBudget(snapshot, {
        maxTokens: 1000,
        failOnAmbiguity: true,
      });

      assert.equal(budget.withinBudget, false);
      assert.ok(budget.overflowTokens > 300);
      assert.equal(budget.ambiguousPairs.length, 2);

      const pairKeys = new Set(
        budget.ambiguousPairs.map((p) => [p.toolA, p.toolB].sort().join("::"))
      );
      assert.ok(pairKeys.has("find_code::search_code"));
      assert.ok(pairKeys.has("list_directory::list_files"));
      assert.ok(budget.recommendations.length >= 2);
    } finally {
      await client.close();
    }
  });
});
