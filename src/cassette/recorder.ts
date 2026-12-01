import type { Cassette, CassetteEntry, McpLockfile } from "../types.js";
import { McpClient, type ExchangeEvent, type McpTransport } from "../transport/index.js";
import { captureSnapshot } from "../lockfile/snapshot.js";
import { RATCHET_VERSION } from "../version.js";
import { computeRequestHash } from "./store.js";

export class CassetteRecorder {
  private readonly entries: CassetteEntry[] = [];
  private seq = 1;

  createExchangeHook(): (event: ExchangeEvent) => void {
    return (event: ExchangeEvent) => {
      const entry: CassetteEntry = {
        seq: this.seq++,
        requestHash: computeRequestHash(event.method, event.params),
        method: event.method,
        ...(event.params !== undefined ? { params: event.params } : {}),
        ...(event.result !== undefined ? { response: event.result } : {}),
        ...(event.error !== undefined ? { error: event.error } : {}),
        durationMs: event.durationMs,
        recordedAt: new Date().toISOString(),
      };
      this.entries.push(entry);
    };
  }

  getEntries(): readonly CassetteEntry[] {
    return this.entries;
  }

  buildCassette(server: {
    name: string;
    version: string;
    protocolVersion: string;
  }): Cassette {
    return {
      format: "ratchet-cassette/1.0",
      recordedAt: new Date().toISOString(),
      ratchetVersion: RATCHET_VERSION,
      server,
      entries: [...this.entries],
    };
  }
}

export interface RecordCallSpec {
  tool: string;
  arguments?: Record<string, unknown>;
}

export interface RecordSessionOptions {
  calls?: RecordCallSpec[];
  timeoutMs?: number;
}

export interface RecordSessionResult {
  cassette: Cassette;
  snapshot: McpLockfile;
}

/**
 * Connects to a live MCP server, records discovery (`initialize`, `tools/list`,
 * `resources/list`, `prompts/list`) plus any specified tool calls, and returns
 * a deterministic replay cassette alongside the captured lockfile snapshot.
 */
export async function recordSession(
  transport: McpTransport,
  options: RecordSessionOptions = {}
): Promise<RecordSessionResult> {
  const recorder = new CassetteRecorder();
  const client = new McpClient({
    transport,
    defaultTimeoutMs: options.timeoutMs ?? 15_000,
    onExchange: recorder.createExchangeHook(),
  });

  try {
    const snapshot = await captureSnapshot(client);

    for (const call of options.calls ?? []) {
      try {
        await client.callTool(call.tool, call.arguments ?? {}, options.timeoutMs);
      } catch {
        // JSON-RPC errors are already recorded by the exchange hook for deterministic error replay.
      }
    }

    const cassette = recorder.buildCassette({
      name: client.serverInfo.name,
      version: client.serverInfo.version,
      protocolVersion: client.protocolVersion,
    });

    return { cassette, snapshot };
  } finally {
    await client.close();
  }
}
