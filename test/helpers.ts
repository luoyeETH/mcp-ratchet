import { spawn, execFile, type ChildProcess } from "node:child_process";
import { resolve } from "node:path";

export const REPO_ROOT = resolve(process.cwd());

export function fixturePath(rel: string): string {
  return resolve(REPO_ROOT, "fixtures", rel);
}

export interface HttpFixtureHandle {
  url: string;
  stop: () => Promise<void>;
}

/**
 * Spawns one of the bundled fixture MCP servers in Streamable HTTP mode on an
 * ephemeral port (0) and waits until it prints its bound LISTENING URL.
 */
export async function startHttpFixture(
  serverRelPath: string,
  options: { sse?: boolean } = {}
): Promise<HttpFixtureHandle> {
  const args = [fixturePath(serverRelPath), "--http", "0", ...(options.sse ? ["--sse"] : [])];
  const proc: ChildProcess = spawn("node", args, { stdio: ["ignore", "pipe", "pipe"] });

  const url = await new Promise<string>((resolveUrl, rejectUrl) => {
    let stderr = "";
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      rejectUrl(new Error(`Timed out waiting for HTTP fixture ${serverRelPath}: ${stderr}`));
    }, 5_000);

    proc.stderr?.setEncoding("utf8");
    proc.stderr?.on("data", (chunk: string) => {
      stderr += chunk;
      const match = /LISTENING\s+(http:\/\/\S+)/.exec(stderr);
      if (match?.[1]) {
        clearTimeout(timer);
        resolveUrl(match[1]);
      }
    });

    proc.once("exit", (code) => {
      clearTimeout(timer);
      rejectUrl(new Error(`HTTP fixture ${serverRelPath} exited early (code=${String(code)}): ${stderr}`));
    });
  });

  return {
    url,
    stop: async () => {
      await new Promise<void>((done) => {
        if (proc.exitCode !== null || proc.killed) {
          done();
          return;
        }
        const killTimer = setTimeout(() => {
          proc.kill("SIGKILL");
          done();
        }, 1_500);
        proc.once("exit", () => {
          clearTimeout(killTimer);
          done();
        });
        proc.kill("SIGTERM");
      });
    },
  };
}

export interface CliExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export function execCli(args: string[]): Promise<CliExecResult> {
  const cliEntry = resolve(REPO_ROOT, "dist", "cli", "index.js");
  return new Promise((resolveResult) => {
    execFile(
      "node",
      [cliEntry, ...args],
      { cwd: REPO_ROOT, env: { ...process.env, NO_COLOR: "1" }, maxBuffer: 8 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const exitCode =
          error && typeof (error as { code?: unknown }).code === "number"
            ? ((error as { code: number }).code)
            : error
              ? 1
              : 0;
        resolveResult({ exitCode, stdout, stderr });
      }
    );
  });
}
