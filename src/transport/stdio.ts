import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import {
  isJsonRpcResponse,
  JsonRpcError,
  McpTransportError,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type McpTransport,
  type TransportDiagnostics,
} from "./jsonrpc.js";

export interface StdioTransportOptions {
  command: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string | undefined>;
  defaultTimeoutMs?: number;
}

interface PendingRequest {
  method: string;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
}

const MAX_STDERR_BYTES = 16_384;

export class StdioMcpTransport implements McpTransport {
  readonly kind = "stdio" as const;
  readonly targetDescriptor: { transport: "stdio"; command: string[] };

  private readonly command: string;
  private readonly args: string[];
  private readonly cwd?: string;
  private readonly env?: Record<string, string | undefined>;
  private readonly defaultTimeoutMs: number;

  private proc: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private stdoutBuffer = "";
  private stderrBuffer = "";
  private readonly protocolViolations: string[] = [];
  private readonly pending = new Map<number | string, PendingRequest>();
  private exitCode: number | null = null;
  private exitSignal: NodeJS.Signals | null = null;
  private closed = false;

  constructor(options: StdioTransportOptions) {
    this.command = options.command;
    this.args = options.args ?? [];
    this.cwd = options.cwd;
    this.env = options.env;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.targetDescriptor = {
      transport: "stdio",
      command: [this.command, ...this.args],
    };
  }

  async start(): Promise<void> {
    if (this.proc) return;
    this.closed = false;
    this.exitCode = null;
    this.exitSignal = null;
    this.stdoutBuffer = "";
    this.stderrBuffer = "";

    await new Promise<void>((resolve, reject) => {
      const child = spawn(this.command, this.args, {
        cwd: this.cwd,
        env: this.env ? { ...process.env, ...this.env } : process.env,
        stdio: ["pipe", "pipe", "pipe"],
      });

      this.proc = child;
      let settled = false;

      child.once("spawn", () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      });

      child.once("error", (err) => {
        const transportErr = new McpTransportError(
          `Failed to spawn MCP server "${this.command}": ${err.message}`,
          { cause: err, stderr: this.stderrBuffer, isCrash: true }
        );
        if (!settled) {
          settled = true;
          reject(transportErr);
        }
        this.failAllPending(transportErr);
      });

      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        this.handleStdoutChunk(chunk);
      });

      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk: string) => {
        this.stderrBuffer += chunk;
        if (this.stderrBuffer.length > MAX_STDERR_BYTES) {
          this.stderrBuffer = this.stderrBuffer.slice(-MAX_STDERR_BYTES);
        }
      });

      child.stdin.on("error", (err) => {
        if (!this.closed) {
          this.failAllPending(
            new McpTransportError(`MCP server stdin broken: ${err.message}`, {
              cause: err,
              stderr: this.stderrBuffer,
              isCrash: true,
            })
          );
        }
      });

      child.once("exit", (code, signal) => {
        this.exitCode = code;
        this.exitSignal = signal;
        this.proc = null;
        if (!this.closed) {
          const detail = this.stderrBuffer.trim()
            ? `\nServer stderr:\n${this.stderrBuffer.trim()}`
            : "";
          this.failAllPending(
            new McpTransportError(
              `MCP server exited unexpectedly (code=${String(code)}, signal=${String(signal)})${detail}`,
              { exitCode: code, signal, stderr: this.stderrBuffer, isCrash: true }
            )
          );
        }
      });
    });
  }

  isAlive(): boolean {
    return this.proc !== null && !this.closed && this.proc.exitCode === null && !this.proc.killed;
  }

  getDiagnostics(): TransportDiagnostics {
    return {
      stderr: this.stderrBuffer,
      exitCode: this.exitCode,
      signal: this.exitSignal,
      protocolViolations: [...this.protocolViolations],
    };
  }

  async request<TResult = unknown>(
    method: string,
    params?: unknown,
    timeoutMs = this.defaultTimeoutMs
  ): Promise<TResult> {
    if (!this.isAlive() || !this.proc) {
      throw new McpTransportError(`Cannot send "${method}": stdio MCP server is not running`, {
        stderr: this.stderrBuffer,
        exitCode: this.exitCode,
        signal: this.exitSignal,
        isCrash: true,
      });
    }

    const id = this.nextId++;
    const payload: JsonRpcRequest = {
      jsonrpc: "2.0",
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    };

    return new Promise<TResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(
          new McpTransportError(`MCP request "${method}" timed out after ${timeoutMs}ms`, {
            stderr: this.stderrBuffer,
            isTimeout: true,
          })
        );
      }, timeoutMs);

      this.pending.set(id, {
        method,
        resolve: resolve as (value: unknown) => void,
        reject,
        timer,
      });

      const line = `${JSON.stringify(payload)}\n`;
      try {
        this.proc!.stdin.write(line, "utf8");
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(
          new McpTransportError(
            `Failed writing "${method}" to MCP server stdin: ${err instanceof Error ? err.message : String(err)}`,
            { cause: err, stderr: this.stderrBuffer, isCrash: true }
          )
        );
      }
    });
  }

  async notify(method: string, params?: unknown): Promise<void> {
    if (!this.isAlive() || !this.proc) {
      return;
    }
    const payload: JsonRpcNotification = {
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {}),
    };
    this.proc.stdin.write(`${JSON.stringify(payload)}\n`, "utf8");
  }

  async close(): Promise<void> {
    this.closed = true;
    const child = this.proc;
    this.failAllPending(new McpTransportError("MCP stdio transport closed"));
    if (!child) return;

    await new Promise<void>((resolve) => {
      let finished = false;
      const done = () => {
        if (!finished) {
          finished = true;
          clearTimeout(killTimer);
          resolve();
        }
      };

      const killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // Process already exited.
        }
        done();
      }, 1500);

      child.once("exit", done);
      try {
        child.stdin.end();
      } catch {
        // Ignore already-closed pipe.
      }
      try {
        child.kill("SIGTERM");
      } catch {
        done();
      }
    });
    this.proc = null;
  }

  private handleStdoutChunk(chunk: string): void {
    this.stdoutBuffer += chunk;
    let newlineIndex = this.stdoutBuffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const rawLine = this.stdoutBuffer.slice(0, newlineIndex).replace(/\r$/, "").trim();
      this.stdoutBuffer = this.stdoutBuffer.slice(newlineIndex + 1);
      if (rawLine.length > 0) {
        this.handleLine(rawLine);
      }
      newlineIndex = this.stdoutBuffer.indexOf("\n");
    }
  }

  private handleLine(line: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      this.protocolViolations.push(`Non-JSON line on stdout: ${line.slice(0, 160)}`);
      return;
    }

    if (!isJsonRpcResponse(parsed)) {
      // Server-initiated notification or malformed message.
      if (typeof parsed === "object" && parsed !== null && "method" in parsed) {
        return;
      }
      this.protocolViolations.push(`Malformed JSON-RPC frame: ${line.slice(0, 160)}`);
      return;
    }

    if (parsed.id === null) {
      this.protocolViolations.push(`JSON-RPC response with null id: ${line.slice(0, 160)}`);
      return;
    }

    const entry = this.pending.get(parsed.id);
    if (!entry) return;

    this.pending.delete(parsed.id);
    clearTimeout(entry.timer);

    if (parsed.error) {
      entry.reject(new JsonRpcError(parsed.error.code, parsed.error.message, parsed.error.data));
      return;
    }
    entry.resolve(parsed.result);
  }

  private failAllPending(error: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(error);
      this.pending.delete(id);
    }
  }
}
