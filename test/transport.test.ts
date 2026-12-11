import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  JsonRpcError,
  McpClient,
  McpTransportError,
  parseSseEvents,
} from "../src/index.js";
import { fixturePath, startHttpFixture } from "./helpers.js";

describe("MCP Transport Layer (stdio + Streamable HTTP/SSE)", () => {
  it("completes full MCP handshake, discovery, and tool calls over stdio", async () => {
    const client = McpClient.fromStdio({
      command: "node",
      args: [fixturePath("clean-server/server.mjs")],
    });

    try {
      const init = await client.connect();
      assert.equal(init.serverInfo.name, "workspace-tools");
      assert.equal(init.serverInfo.version, "1.0.0");
      assert.equal(init.protocolVersion, "2025-03-26");

      const tools = await client.listTools();
      assert.equal(tools.length, 5);
      assert.ok(tools.some((t) => t.name === "read_file"));

      const resources = await client.listResources();
      assert.equal(resources.length, 2);

      const prompts = await client.listPrompts();
      assert.equal(prompts.length, 1);

      const okRes = await client.callTool("read_file", { path: "README.md" });
      assert.ok(!okRes.isError);
      assert.match(okRes.content[0]?.text ?? "", /Workspace Demo/);

      const blockedRes = await client.callTool("read_file", { path: "../../etc/passwd" });
      assert.equal(blockedRes.isError, true);

      await assert.rejects(
        () => client.callTool("create_issue", { title: "x", body: "y", state: "nope" }),
        (err: unknown) => err instanceof JsonRpcError && err.code === -32602
      );
    } finally {
      await client.close();
    }
    assert.equal(client.isAlive(), false);
  });

  it("communicates over Streamable HTTP (JSON response mode) with Mcp-Session-Id tracking", async () => {
    const fixture = await startHttpFixture("clean-server/server.mjs", { sse: false });
    const client = McpClient.fromHttp({ url: fixture.url });

    try {
      const init = await client.connect();
      assert.equal(init.serverInfo.name, "workspace-tools");
      assert.ok(client.getDiagnostics().sessionId?.startsWith("fixture-"));

      const tools = await client.listTools();
      assert.equal(tools.length, 5);

      const callRes = await client.callTool("get_git_status", { includeUntracked: true });
      const parsed = JSON.parse(callRes.content[0]?.text ?? "{}");
      assert.equal(parsed.branch, "main");
      assert.equal(parsed.includeUntracked, true);
    } finally {
      await client.close();
      await fixture.stop();
    }
  });

  it("communicates over Streamable HTTP in SSE (text/event-stream) mode", async () => {
    const fixture = await startHttpFixture("clean-server/server.mjs", { sse: true });
    const client = McpClient.fromHttp({ url: fixture.url });

    try {
      const init = await client.connect();
      assert.equal(init.serverInfo.name, "workspace-tools");

      const tools = await client.listTools();
      assert.equal(tools.length, 5);

      const callRes = await client.callTool("search_code", { query: "greet" });
      const parsed = JSON.parse(callRes.content[0]?.text ?? "{}");
      assert.equal(parsed.matches.length, 1);
      assert.equal(parsed.matches[0].file, "src/app.ts");
    } finally {
      await client.close();
      await fixture.stop();
    }
  });

  it("parses multi-line SSE frames and ignores comments cleanly", () => {
    const raw =
      ": keep-alive\r\n\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\r\ndata: \"result\":{\"ok\":true}}\r\n\r\n";
    const events = parseSseEvents(raw);
    assert.equal(events.length, 1);
    assert.equal(events[0]?.event, "message");
    const parsed = JSON.parse(events[0]!.data);
    assert.equal(parsed.result.ok, true);
  });

  it("rejects invalid HTTP URLs with McpTransportError", async () => {
    const client = McpClient.fromHttp({ url: "ftp://example.com/mcp" });
    await assert.rejects(
      () => client.connect(),
      (err: unknown) => err instanceof McpTransportError
    );
  });
});
