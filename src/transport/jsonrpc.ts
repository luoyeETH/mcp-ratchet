export const MCP_PROTOCOL_VERSION = "2025-03-26";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: number | string;
  method: string;
  params?: unknown;
}

export interface JsonRpcNotification {
  jsonrpc: "2.0";
  method: string;
  params?: unknown;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: number | string | null;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

export class JsonRpcError extends Error {
  readonly code: number;
  readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(`JSON-RPC error ${code}: ${message}`);
    this.name = "JsonRpcError";
    this.code = code;
    this.data = data;
  }
}

export interface TransportErrorOptions {
  cause?: unknown;
  stderr?: string;
  exitCode?: number | null;
  signal?: string | null;
  isCrash?: boolean;
  isTimeout?: boolean;
  isProtocolError?: boolean;
}

export class McpTransportError extends Error {
  readonly stderr?: string;
  readonly exitCode?: number | null;
  readonly signal?: string | null;
  readonly isCrash: boolean;
  readonly isTimeout: boolean;
  readonly isProtocolError: boolean;

  constructor(message: string, options: TransportErrorOptions = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "McpTransportError";
    this.stderr = options.stderr;
    this.exitCode = options.exitCode;
    this.signal = options.signal;
    this.isCrash = options.isCrash ?? false;
    this.isTimeout = options.isTimeout ?? false;
    this.isProtocolError = options.isProtocolError ?? false;
  }
}

export interface TransportDiagnostics {
  stderr?: string;
  exitCode?: number | null;
  signal?: string | null;
  sessionId?: string;
  protocolViolations?: string[];
}

export interface McpTransport {
  readonly kind: "stdio" | "http" | "cassette";
  readonly targetDescriptor: {
    transport: "stdio" | "http" | "cassette";
    command?: string[];
    url?: string;
  };
  start(): Promise<void>;
  request<TResult = unknown>(method: string, params?: unknown, timeoutMs?: number): Promise<TResult>;
  notify(method: string, params?: unknown): Promise<void>;
  close(): Promise<void>;
  isAlive(): boolean;
  getDiagnostics(): TransportDiagnostics;
}

export function isJsonRpcResponse(value: unknown): value is JsonRpcResponse {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  if (candidate.jsonrpc !== "2.0") return false;
  return "id" in candidate && ("result" in candidate || "error" in candidate);
}
