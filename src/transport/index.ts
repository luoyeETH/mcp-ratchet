import type {
  InitializeResult,
  McpCapabilities,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
  McpToolCallResult,
} from "../types.js";
import { RATCHET_VERSION } from "../version.js";
import {
  JsonRpcError,
  MCP_PROTOCOL_VERSION,
  type McpTransport,
  type TransportDiagnostics,
} from "./jsonrpc.js";
import { StdioMcpTransport, type StdioTransportOptions } from "./stdio.js";
import { HttpMcpTransport, type HttpTransportOptions } from "./http.js";

export interface ExchangeEvent {
  method: string;
  params?: unknown;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
  durationMs: number;
}

export interface McpClientOptions {
  transport: McpTransport;
  clientName?: string;
  clientVersion?: string;
  protocolVersion?: string;
  defaultTimeoutMs?: number;
  onExchange?: (event: ExchangeEvent) => void;
}

interface ToolsListPage {
  tools?: McpTool[];
  nextCursor?: string;
}

interface ResourcesListPage {
  resources?: McpResource[];
  nextCursor?: string;
}

interface PromptsListPage {
  prompts?: McpPrompt[];
  nextCursor?: string;
}

const MAX_PAGES = 100;

export class McpClient {
  readonly transport: McpTransport;
  private readonly clientName: string;
  private readonly clientVersion: string;
  private readonly requestedProtocolVersion: string;
  private readonly defaultTimeoutMs: number;
  private readonly onExchange?: (event: ExchangeEvent) => void;

  private initResult: InitializeResult | null = null;
  private connected = false;

  constructor(options: McpClientOptions) {
    this.transport = options.transport;
    this.clientName = options.clientName ?? "mcp-ratchet";
    this.clientVersion = options.clientVersion ?? RATCHET_VERSION;
    this.requestedProtocolVersion = options.protocolVersion ?? MCP_PROTOCOL_VERSION;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.onExchange = options.onExchange;
  }

  static fromStdio(
    options: StdioTransportOptions,
    clientOptions?: Omit<McpClientOptions, "transport">
  ): McpClient {
    return new McpClient({
      ...clientOptions,
      transport: new StdioMcpTransport(options),
    });
  }

  static fromHttp(
    options: HttpTransportOptions,
    clientOptions?: Omit<McpClientOptions, "transport">
  ): McpClient {
    return new McpClient({
      ...clientOptions,
      transport: new HttpMcpTransport(options),
    });
  }

  get serverInfo(): McpServerInfo {
    return this.initResult?.serverInfo ?? { name: "unknown", version: "0.0.0" };
  }

  get capabilities(): McpCapabilities {
    return this.initResult?.capabilities ?? {};
  }

  get protocolVersion(): string {
    return this.initResult?.protocolVersion ?? this.requestedProtocolVersion;
  }

  get instructions(): string | undefined {
    return this.initResult?.instructions;
  }

  isAlive(): boolean {
    return this.transport.isAlive();
  }

  getDiagnostics(): TransportDiagnostics {
    return this.transport.getDiagnostics();
  }

  async connect(): Promise<InitializeResult> {
    if (this.connected && this.initResult) {
      return this.initResult;
    }

    await this.transport.start();
    const result = await this.rawRequest<InitializeResult>("initialize", {
      protocolVersion: this.requestedProtocolVersion,
      capabilities: {},
      clientInfo: {
        name: this.clientName,
        version: this.clientVersion,
      },
    });

    this.initResult = result;
    this.connected = true;
    await this.transport.notify("notifications/initialized");
    return result;
  }

  async rawRequest<TResult = unknown>(
    method: string,
    params?: unknown,
    timeoutMs = this.defaultTimeoutMs
  ): Promise<TResult> {
    const start = performance.now();
    try {
      const result = await this.transport.request<TResult>(method, params, timeoutMs);
      const durationMs = Math.round((performance.now() - start) * 100) / 100;
      this.onExchange?.({ method, params, result, durationMs });
      return result;
    } catch (err) {
      const durationMs = Math.round((performance.now() - start) * 100) / 100;
      if (err instanceof JsonRpcError) {
        this.onExchange?.({
          method,
          params,
          error: { code: err.code, message: err.message, data: err.data },
          durationMs,
        });
      }
      throw err;
    }
  }

  async listTools(): Promise<McpTool[]> {
    const all: McpTool[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const res = await this.rawRequest<ToolsListPage>(
        "tools/list",
        cursor !== undefined ? { cursor } : {}
      );
      if (Array.isArray(res.tools)) {
        all.push(...res.tools);
      }
      if (!res.nextCursor) break;
      cursor = res.nextCursor;
    }
    return all;
  }

  async listResources(): Promise<McpResource[]> {
    const all: McpResource[] = [];
    let cursor: string | undefined;
    try {
      for (let page = 0; page < MAX_PAGES; page++) {
        const res = await this.rawRequest<ResourcesListPage>(
          "resources/list",
          cursor !== undefined ? { cursor } : {}
        );
        if (Array.isArray(res.resources)) {
          all.push(...res.resources);
        }
        if (!res.nextCursor) break;
        cursor = res.nextCursor;
      }
    } catch (err) {
      if (err instanceof JsonRpcError && (err.code === -32601 || err.code === -32600)) {
        return [];
      }
      throw err;
    }
    return all;
  }

  async listPrompts(): Promise<McpPrompt[]> {
    const all: McpPrompt[] = [];
    let cursor: string | undefined;
    try {
      for (let page = 0; page < MAX_PAGES; page++) {
        const res = await this.rawRequest<PromptsListPage>(
          "prompts/list",
          cursor !== undefined ? { cursor } : {}
        );
        if (Array.isArray(res.prompts)) {
          all.push(...res.prompts);
        }
        if (!res.nextCursor) break;
        cursor = res.nextCursor;
      }
    } catch (err) {
      if (err instanceof JsonRpcError && (err.code === -32601 || err.code === -32600)) {
        return [];
      }
      throw err;
    }
    return all;
  }

  async callTool(
    name: string,
    args: Record<string, unknown> = {},
    timeoutMs = this.defaultTimeoutMs
  ): Promise<McpToolCallResult> {
    return this.rawRequest<McpToolCallResult>(
      "tools/call",
      { name, arguments: args },
      timeoutMs
    );
  }

  async close(): Promise<void> {
    this.connected = false;
    await this.transport.close();
  }
}

export * from "./jsonrpc.js";
export * from "./stdio.js";
export * from "./http.js";
