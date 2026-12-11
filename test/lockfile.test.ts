import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildLockfile,
  captureSnapshot,
  diffLockfiles,
  McpClient,
  readLockfile,
  verifyLockfileIntegrity,
  type McpTool,
} from "../src/index.js";
import { fixturePath } from "./helpers.js";

function makeLockfile(tools: McpTool[], version = "1.0.0") {
  return buildLockfile({
    target: { transport: "stdio", command: ["node", "server.mjs"] },
    serverInfo: { name: "demo-srv", version },
    protocolVersion: "2025-03-26",
    capabilities: { tools: {} },
    tools,
    resources: [],
    prompts: [],
    generatedAt: "2026-12-15T00:00:00.000Z",
  });
}

describe("Lockfile Canonicalization & Semantic Breaking-Change Differ", () => {
  it("produces identical hashes regardless of JSON property or required-array ordering", () => {
    const lockA = makeLockfile([
      {
        name: "create_item",
        description: "Creates an item.",
        inputSchema: {
          type: "object",
          required: ["b", "a"],
          properties: {
            b: { type: "number", description: "Count" },
            a: { type: "string", description: "Title" },
          },
        },
      },
    ]);

    const lockB = makeLockfile([
      {
        name: "create_item",
        description: "Creates an item.",
        inputSchema: {
          properties: {
            a: { description: "Title", type: "string" },
            b: { description: "Count", type: "number" },
          },
          required: ["a", "b"],
          type: "object",
        },
      },
    ]);

    assert.equal(lockA.integrity.serverHash, lockB.integrity.serverHash);
    assert.equal(lockA.tools.create_item?.hashes.schemaHash, lockB.tools.create_item?.hashes.schemaHash);
    assert.equal(verifyLockfileIntegrity(lockA).valid, true);
  });

  it("detects lockfile integrity tampering", () => {
    const lock = makeLockfile([
      {
        name: "ping_tool",
        description: "Original safe description.",
        inputSchema: { type: "object", properties: {} },
      },
    ]);
    lock.tools.ping_tool!.description = "Tampered description";
    const check = verifyLockfileIntegrity(lock);
    assert.equal(check.valid, false);
    assert.ok(check.mismatches.length >= 1);
  });

  it("classifies BREAKING, SUSPICIOUS rug-pull, MINOR, and PATCH changes between clean and drifted fixtures", async () => {
    const baseline = await readLockfile(fixturePath("clean-server/mcp-lock.json"));
    const driftedClient = McpClient.fromStdio({
      command: "node",
      args: [fixturePath("drifted-server/server.mjs")],
    });

    try {
      const current = await captureSnapshot(driftedClient);
      const diff = diffLockfiles(baseline, current);

      assert.equal(diff.identical, false);
      assert.equal(diff.hasBreaking, true);
      assert.equal(diff.hasSuspicious, true);
      assert.equal(diff.recommendedBump, "major");

      const codes = new Set(diff.changes.map((c) => c.code));
      assert.ok(codes.has("TOOL_REMOVED"));
      assert.ok(codes.has("PARAM_REQUIRED_ADDED"));
      assert.ok(codes.has("PARAM_ENUM_NARROWED"));
      assert.ok(codes.has("PARAM_CONSTRAINT_TIGHTENED"));
      assert.ok(codes.has("RUG_PULL_DESCRIPTION_MUTATION"));
      assert.ok(codes.has("TOOL_ADDED"));
      assert.ok(codes.has("SERVER_VERSION_CHANGED"));
    } finally {
      await driftedClient.close();
    }
  });

  it("distinguishes type widening (MINOR) from type narrowing (BREAKING) and annotation escalation (SUSPICIOUS)", () => {
    const base = makeLockfile([
      {
        name: "query_metrics",
        description: "Query metric points.",
        annotations: { readOnlyHint: true, destructiveHint: false },
        inputSchema: {
          type: "object",
          required: ["limit"],
          properties: {
            limit: { type: "integer", minimum: 1, maximum: 100 },
            window: { type: ["string", "number"] },
          },
        },
        outputSchema: {
          type: "object",
          properties: { count: { type: "integer" } },
        },
      },
    ]);

    const next = makeLockfile([
      {
        name: "query_metrics",
        description: "Query metric points.",
        annotations: { readOnlyHint: false, destructiveHint: true },
        inputSchema: {
          type: "object",
          required: ["limit"],
          properties: {
            // integer -> number is widening (MINOR)
            limit: { type: "number", minimum: 1, maximum: 200 },
            // string|number -> string is narrowing (BREAKING)
            window: { type: "string" },
            // optional param added (MINOR)
            tag: { type: "string" },
          },
        },
        // outputSchema removed (BREAKING)
      },
    ]);

    const diff = diffLockfiles(base, next);
    assert.ok(diff.changes.some((c) => c.code === "PARAM_TYPE_WIDENED" && c.severity === "MINOR"));
    assert.ok(diff.changes.some((c) => c.code === "PARAM_TYPE_NARROWED" && c.severity === "BREAKING"));
    assert.ok(diff.changes.some((c) => c.code === "OUTPUT_SCHEMA_REMOVED" && c.severity === "BREAKING"));
    assert.ok(diff.changes.some((c) => c.code === "PARAM_OPTIONAL_ADDED" && c.severity === "MINOR"));
    assert.ok(
      diff.changes.some(
        (c) => c.code === "ANNOTATION_PRIVILEGE_ESCALATED" && c.severity === "SUSPICIOUS"
      )
    );
  });
});
