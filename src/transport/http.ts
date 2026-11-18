import {
  isJsonRpcResponse,
  JsonRpcError,
  MCP_PROTOCOL_VERSION,
  McpTransportError,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpTransport,
  type TransportDiagnostics,
} from "./jsonrpc.js";

export interface HttpTransportOptions {
  url: string;
  headers?: Record<string, string>;
  defaultTimeoutMs?: number;
  protocolVersion?: string;
}

/**
 * Parses Server-Sent Events (SSE) payloads and returns extracted data blocks.
 */
export function parseSseEvents(rawText: string): Array<{ event: string; data: string }> {
  const events: Array<{ event: string; data: string }> = [];
  const normalized = rawText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const blocks = normalized.split("\n\n");

  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = "message";
    const dataLines: string[] = [];

    for (const line of block.split("\n")) {
      if (line.startsWith(":") || line.length === 0) continue;
      const colonIdx = line.indexOf(":");
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
      if (value.startsWith(" ")) value = value.slice(1);

      if (field === "event") {
        eventName = value || "message";
      } else if (field === "data") {
        dataLines.push(value);
      }
    }

    if (dataLines.length > 0) {
      events.push({ event: eventName, data: dataLines.join("\n") });
    }
  }

  return events;
}

export class HttpMcpTransport implements McpTransport {
  readonly kind = "http" as const;
  readonly targetDescriptor: { transport: "http"; url: string };

  private readonly url: string;
  private readonly customHeaders: Record<string, string>;
  private readonly defaultTimeoutMs: number;
  private protocolVersion: string;
  private sessionId?: string;
  private nextId = 1;
  private active = false;
  private readonly protocolViolations: string[] = [];

  constructor(options: HttpTransportOptions) {
    this.url = options.url;
    this.customHeaders = options.headers ? { ...options.headers } : {};
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.protocolVersion = options.protocolVersion ?? MCP_PROTOCOL_VERSION;
    this.targetDescriptor = {
      transport: "http",
      url: this.url,
    };
  }

  async start(): Promise<void> {
    // Validate URL eagerly.
    try {
      const parsed = new URL(this.url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error(`Unsupported protocol "${parsed.protocol}"`);
      }
    } catch (err) {
      throw new McpTransportError(
        `Invalid MCP HTTP URL "${this.url}": ${err instanceof Error ? err.message : String(err)}`,
        { cause: err }
      );
    }
    this.active = true;
  }

  isAlive(): boolean {
    return this.active;
  }

  getDiagnostics(): TransportDiagnostics {
    return {
      sessionId: this.sessionId,
      protocolViolations: [...this.protocolViolations],
    };
  }

  async request<TResult = unknown>(
    method: string,
    params?: unknown,
    timeoutMs = this.defaultTimeoutMs
  ): Promise<TResult> {
    if (!this.active) {
      throw new McpTransportError(`HTTP transport is not started for "${method}"`);
    }

    const id = this.nextId++;
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(this.url, {
        method: "POST",
        headers: this.buildHeaders(),
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const returnedSessionId = response.headers.get("mcp-session-id");
      if (returnedSessionId) {
        this.sessionId = returnedSessionId;
      }

      if (!response.ok) {
        const bodyText = await response.text().catch(() => "");
        const isServerCrash = response.status >= 500;
        throw new McpTransportError(
          `MCP HTTP ${response.status} ${response.statusText} for "${method}"${
            bodyText ? `: ${bodyText.slice(0, 240)}` : ""
          }`,
          { isCrash: isServerCrash }
        );
      }

      const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
      let rpcResponse: JsonRpcResponse | undefined;

      if (contentType.includes("text/event-stream")) {
        const sseText = await response.text();
        const events = parseSseEvents(sseText);
        for (const evt of events) {
          if (evt.data === "[DONE]") continue;
          try {
            const parsed = JSON.parse(evt.data);
            if (isJsonRpcResponse(parsed) && parsed.id === id) {
              rpcResponse = parsed;
              break;
            }
          } catch {
            this.protocolViolations.push(`Malformed SSE JSON data: ${evt.data.slice(0, 140)}`);
          }
        }
        if (!rpcResponse) {
          throw new McpTransportError(
            `SSE stream for "${method}" ended without matching JSON-RPC response id=${id}`,
            { isProtocolError: true }
          );
        }
      } else {
        const rawBody = await response.text();
        let parsed: unknown;
        try {
          parsed = JSON.parse(rawBody);
        } catch (err) {
          this.protocolViolations.push(`Non-JSON HTTP body: ${rawBody.slice(0, 140)}`);
          throw new McpTransportError(
            `Invalid JSON response from MCP HTTP server for "${method}"`,
            { cause: err, isProtocolError: true }
          );
        }

        if (Array.isArray(parsed)) {
          rpcResponse = parsed.find((item): item is JsonRpcResponse =>
            isJsonRpcResponse(item) && item.id === id
          );
        } else if (isJsonRpcResponse(parsed)) {
          rpcResponse = parsed;
        }

        if (!rpcResponse) {
          this.protocolViolations.push(`Invalid JSON-RPC payload: ${rawBody.slice(0, 140)}`);
          throw new McpTransportError(
            `Malformed JSON-RPC response from MCP HTTP server for "${method}"`,
            { isProtocolError: true }
          );
        }
      }

      if (rpcResponse.error) {
        throw new JsonRpcError(
          rpcResponse.error.code,
          rpcResponse.error.message,
          rpcResponse.error.data
        );
      }

      if (
        method === "initialize" &&
        typeof rpcResponse.result === "object" &&
        rpcResponse.result !== null &&
        "protocolVersion" in rpcResponse.result &&
        typeof (rpcResponse.result as Record<string, unknown>).protocolVersion === "string"
      ) {
        this.protocolVersion = (rpcResponse.result as Record<string, unknown>)
          .protocolVersion as string;
      }

      return rpcResponse.result as TResult;
    } catch (err) {
      if (err instanceof JsonRpcError || err instanceof McpTransportError) {
        throw err;
      }
      if (err instanceof Error && err.name === "AbortError") {
        throw new McpTransportError(
          `MCP HTTP request "${method}" timed out after ${timeoutMs}ms`,
          { cause: err, isTimeout: true }
        );
      }
      throw new McpTransportError(
        `MCP HTTP transport error for "${method}": ${err instanceof Error ? err.message : String(err)}`,
        { cause: err, isCrash: true }
      );
    } finally {
      clearTimeout(timer);
    }
  }

  async notify(method: string, params?: unknown): Promise<void> {
    if (!this.active) return;
    const payload: JsonRpcNotification = {
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {}),
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(this.defaultTimeoutMs, 5_000));
    try {
      const response = await fetch(this.url, {
        method: "POST",
        headers: this.buildHeaders(),
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      const returnedSessionId = response.headers.get("mcp-session-id");
      if (returnedSessionId) {
        this.sessionId = returnedSessionId;
      }
      // Consume body to allow keep-alive socket reuse.
      await response.arrayBuffer().catch(() => undefined);
    } catch {
      // Notifications are best-effort per JSON-RPC 2.0.
    } finally {
      clearTimeout(timer);
    }
  }

  async close(): Promise<void> {
    this.active = false;
    if (!this.sessionId) return;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2_000);
    try {
      await fetch(this.url, {
        method: "DELETE",
        headers: this.buildHeaders(),
        signal: controller.signal,
      }).catch(() => undefined);
    } finally {
      clearTimeout(timer);
      this.sessionId = undefined;
    }
  }

  private buildHeaders(): Record<string, string> {
    return {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": this.protocolVersion,
      ...(this.sessionId ? { "Mcp-Session-Id": this.sessionId } : {}),
      ...this.customHeaders,
    };
  }
}
