import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { Cassette, CassetteEntry } from "../types.js";
import {
  JsonRpcError,
  type JsonRpcResponse,
  type McpTransport,
  type TransportDiagnostics,
} from "../transport/jsonrpc.js";
import { computeRequestHash } from "./store.js";

export interface ReplayOptions {
  /** If true, replays exact sequence per hash once and errors on extra calls. Default: false (repeats last match for idempotent playback). */
  strictSequence?: boolean;
  /** Optional synthetic latency multiplier (0 = instant CI replay). Default: 0. */
  timingScale?: number;
}

export class CassetteMatcher {
  private readonly queues = new Map<string, CassetteEntry[]>();
  private readonly cursors = new Map<string, number>();
  private readonly strictSequence: boolean;

  constructor(cassette: Cassette, options: ReplayOptions = {}) {
    this.strictSequence = options.strictSequence ?? false;
    for (const entry of cassette.entries) {
      const list = this.queues.get(entry.requestHash) ?? [];
      list.push(entry);
      this.queues.set(entry.requestHash, list);
    }
  }

  match(method: string, params?: unknown): CassetteEntry | null {
    const hash = computeRequestHash(method, params);
    const list = this.queues.get(hash);
    if (!list || list.length === 0) {
      return null;
    }

    const cursor = this.cursors.get(hash) ?? 0;
    if (cursor < list.length) {
      this.cursors.set(hash, cursor + 1);
      return list[cursor] ?? null;
    }

    if (this.strictSequence) {
      return null;
    }
    return list[list.length - 1] ?? null;
  }
}

/**
 * In-process deterministic MCP transport backed by a recorded cassette.
 * Enables zero-subprocess, zero-network CI verification.
 */
export class CassetteReplayTransport implements McpTransport {
  readonly kind = "cassette" as const;
  readonly targetDescriptor: { transport: "cassette" } = { transport: "cassette" };

  private readonly matcher: CassetteMatcher;
  private readonly timingScale: number;
  private active = false;

  constructor(cassette: Cassette, options: ReplayOptions = {}) {
    this.matcher = new CassetteMatcher(cassette, options);
    this.timingScale = options.timingScale ?? 0;
  }

  async start(): Promise<void> {
    this.active = true;
  }

  isAlive(): boolean {
    return this.active;
  }

  getDiagnostics(): TransportDiagnostics {
    return {};
  }

  async request<TResult = unknown>(method: string, params?: unknown): Promise<TResult> {
    const matched = this.matcher.match(method, params);
    if (!matched) {
      throw new JsonRpcError(
        -32004,
        `Cassette miss: no recorded response for method "${method}"`
      );
    }

    if (this.timingScale > 0 && matched.durationMs > 0) {
      await new Promise((resolve) =>
        setTimeout(resolve, Math.min(2_000, matched.durationMs * this.timingScale))
      );
    }

    if (matched.error) {
      throw new JsonRpcError(matched.error.code, matched.error.message, matched.error.data);
    }
    return matched.response as TResult;
  }

  async notify(): Promise<void> {
    // Notifications produce no response during replay.
  }

  async close(): Promise<void> {
    this.active = false;
  }
}

function handleRpcObject(matcher: CassetteMatcher, msg: unknown): JsonRpcResponse | null {
  if (typeof msg !== "object" || msg === null) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC request" },
    };
  }
  const req = msg as Record<string, unknown>;
  const method = typeof req.method === "string" ? req.method : "";
  const id =
    typeof req.id === "number" || typeof req.id === "string" || req.id === null
      ? req.id
      : undefined;

  // Notification (no id) -> no response
  if (id === undefined) {
    return null;
  }

  const matched = matcher.match(method, req.params);
  if (!matched) {
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32004,
        message: `Cassette miss: no recorded interaction for "${method}"`,
      },
    };
  }

  if (matched.error) {
    return {
      jsonrpc: "2.0",
      id,
      error: matched.error,
    };
  }
  return {
    jsonrpc: "2.0",
    id,
    result: matched.response,
  };
}

/**
 * Runs a standalone stdio JSON-RPC 2.0 mock MCP server replaying a cassette.
 */
export async function serveCassetteStdio(
  cassette: Cassette,
  options: ReplayOptions & {
    input?: NodeJS.ReadableStream;
    output?: NodeJS.WritableStream;
  } = {}
): Promise<void> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const matcher = new CassetteMatcher(cassette, options);

  let buffer = "";

  await new Promise<void>((resolve) => {
    input.setEncoding("utf8");
    input.on("data", (chunk: string) => {
      buffer += chunk;
      let idx = buffer.indexOf("\n");
      while (idx !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "").trim();
        buffer = buffer.slice(idx + 1);
        if (line.length > 0) {
          let response: JsonRpcResponse | null;
          try {
            response = handleRpcObject(matcher, JSON.parse(line));
          } catch {
            response = {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "Parse error" },
            };
          }
          if (response) {
            output.write(`${JSON.stringify(response)}\n`);
          }
        }
        idx = buffer.indexOf("\n");
      }
    });

    input.once("end", () => resolve());
    input.once("close", () => resolve());
  });
}

export interface HttpReplayServerHandle {
  url: string;
  port: number;
  close: () => Promise<void>;
}

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * Starts a zero-dependency Streamable HTTP (JSON + optional SSE) MCP replay server.
 */
export async function startCassetteHttpServer(
  cassette: Cassette,
  options: ReplayOptions & { host?: string; port?: number; sse?: boolean } = {}
): Promise<HttpReplayServerHandle> {
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 0;
  const useSse = options.sse ?? false;
  const matcher = new CassetteMatcher(cassette, options);
  const sessionId = `ratchet-replay-${randomUUID().slice(0, 8)}`;

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    if (req.method === "DELETE") {
      res.writeHead(204, { "Mcp-Session-Id": sessionId });
      res.end();
      return;
    }

    if (req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "ok",
          mode: "mcp-ratchet-cassette-replay",
          server: cassette.server,
          entries: cassette.entries.length,
        })
      );
      return;
    }

    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Method Not Allowed" }));
      return;
    }

    try {
      const raw = await readRequestBody(req);
      const parsed = JSON.parse(raw);
      const rpcResponse = handleRpcObject(matcher, parsed);

      if (!rpcResponse) {
        res.writeHead(202, { "Mcp-Session-Id": sessionId });
        res.end();
        return;
      }

      const accept = req.headers.accept ?? "";
      if (useSse && accept.includes("text/event-stream")) {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          "Mcp-Session-Id": sessionId,
        });
        res.write(`event: message\ndata: ${JSON.stringify(rpcResponse)}\n\n`);
        res.end();
      } else {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Mcp-Session-Id": sessionId,
        });
        res.end(JSON.stringify(rpcResponse));
      }
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        })
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, host, () => resolve());
  });

  const address = server.address() as AddressInfo;
  const url = `http://${host}:${address.port}/mcp`;

  return {
    url,
    port: address.port,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
