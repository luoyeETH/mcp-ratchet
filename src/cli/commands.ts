import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type {
  McpLockfile,
  ReportFormat,
  SecuritySeverity,
} from "../types.js";
import { McpClient } from "../transport/index.js";
import {
  captureSnapshot,
  diffLockfiles,
  readLockfile,
  serializeLockfile,
  writeLockfile,
} from "../lockfile/index.js";
import { auditBudget } from "../budget/index.js";
import {
  CassetteReplayTransport,
  fuzzServer,
  loadContractSuite,
  readCassette,
  recordSession,
  runContractSuite,
  serveCassetteStdio,
  startCassetteHttpServer,
  writeCassette,
  type RecordCallSpec,
} from "../cassette/index.js";
import {
  formatAuditMarkdown,
  formatAuditReport,
  formatBudgetTerminal,
  formatContractTerminal,
  formatDiffMarkdown,
  formatDiffTerminal,
  formatFuzzTerminal,
  formatSarifJson,
  generateHtmlReport,
} from "../report/index.js";
import { runAudit, runAuditFromSnapshot } from "../audit.js";
import { RATCHET_VERSION } from "../version.js";
import {
  getBoolFlag,
  getMultiStringFlag,
  getNumberFlag,
  getStringFlag,
  parseCliArgs,
  type ParsedArgs,
} from "./args.js";

export interface CliResult {
  exitCode: number;
  stdout?: string;
  stderr?: string;
}

export const HELP_TEXT = `mcp-ratchet v${RATCHET_VERSION}
Zero-LLM CI contract lockfile, rug-pull scanner, context-tax gate & cassette fuzzer for MCP servers.

USAGE
  mcp-ratchet <command> [options] [-- <server-command> [args...]]

COMMANDS
  snapshot    Capture canonical SHA-256 mcp-lock.json from a stdio/HTTP MCP server
  diff        Semantically diff a live server (or lockfile) against a baseline lockfile
  audit       Run full CI gate (security scan + budget gate + optional lockfile diff/fuzz/contracts)
  budget      Audit context-window token tax and detect confusable/duplicate tools
  fuzz        Run deterministic JSON Schema boundary fuzzer against a live MCP server
  record      Record MCP discovery + tool calls into a deterministic JSON cassette
  replay      Replay a cassette as a stdio/HTTP mock server or run offline contract tests
  report      Generate single-file HTML, SARIF 2.1.0, Markdown, or JSON audit artifacts

TARGET SELECTION
  -- <cmd> [args...]        Connect to a local MCP server over stdio
  --url <http(s)://...>     Connect to a Streamable HTTP / SSE MCP server
  -H, --header "K: V"       Extra HTTP header (repeatable)
  --cassette <file.json>    Replay an offline JSON-RPC cassette
  --snapshot <lock.json>    Audit or report directly from a saved lockfile (offline)

COMMON OPTIONS
  -l, --lockfile <path>     Baseline mcp-lock.json path
  -o, --output <path>       Write primary output to a file
  -f, --format <fmt>        terminal | json | markdown | sarif | html
  --fail-on <sev>           Security failure threshold: critical | high | medium | low (default: high)
  --max-tokens <n>          Maximum allowed server context-tax token ceiling
  --max-tool-tokens <n>     Maximum allowed tokens for any single tool
  --fail-on-ambiguity       Fail CI if confusable/overlapping tools are detected
  --strict-validation       In fuzz mode, fail when server accepts invalid required/type/enum inputs
  --seed <n>                Deterministic PRNG seed for fuzzing (default: 1337)
  --timeout <ms>            Per-request timeout in milliseconds (default: 15000)
  --no-color                Disable ANSI colors
  -h, --help                Show this help
  -v, --version             Print version

EXAMPLES
  mcp-ratchet snapshot -o mcp-lock.json -- node fixtures/clean-server/server.mjs
  mcp-ratchet diff -l fixtures/clean-server/mcp-lock.json -- node fixtures/drifted-server/server.mjs
  mcp-ratchet audit --max-tokens 1500 --sarif-out audit.sarif --html-out audit.html -- node fixtures/poisoned-server/server.mjs
  mcp-ratchet budget --max-tokens 1000 --fail-on-ambiguity -- node fixtures/drifted-server/server.mjs
  mcp-ratchet fuzz --strict-validation -- node fixtures/clean-server/server.mjs
  mcp-ratchet record -o session.cassette.json --contracts fixtures/clean-server/contracts.yaml -- node fixtures/clean-server/server.mjs
  mcp-ratchet replay session.cassette.json --contracts fixtures/clean-server/contracts.yaml
`;

function parseHeaders(rawList: string[]): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const item of rawList) {
    const idx = item.indexOf(":");
    if (idx === -1) {
      throw new Error(`Invalid --header format "${item}": expected "Name: Value"`);
    }
    headers[item.slice(0, idx).trim()] = item.slice(idx + 1).trim();
  }
  return headers;
}

function parseSeverity(raw: string | undefined): SecuritySeverity {
  if (!raw) return "HIGH";
  const upper = raw.toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH" || upper === "MEDIUM" || upper === "LOW") {
    return upper;
  }
  throw new Error(`Invalid --fail-on severity "${raw}": expected critical, high, medium, or low`);
}

function parseFormat(raw: string | undefined, fallback: ReportFormat = "terminal"): ReportFormat {
  if (!raw) return fallback;
  const lower = raw.toLowerCase();
  if (
    lower === "terminal" ||
    lower === "json" ||
    lower === "markdown" ||
    lower === "sarif" ||
    lower === "html"
  ) {
    return lower;
  }
  throw new Error(`Invalid --format "${raw}": expected terminal, json, markdown, sarif, or html`);
}

function colorOption(flags: ParsedArgs["flags"]): boolean | undefined {
  if (getBoolFlag(flags, "no-color")) return false;
  if (getBoolFlag(flags, "color")) return true;
  return undefined;
}

async function createClientFromArgs(parsed: ParsedArgs): Promise<McpClient> {
  const url = getStringFlag(parsed.flags, "url");
  const cassettePath = getStringFlag(parsed.flags, "cassette");
  const timeoutMs = getNumberFlag(parsed.flags, "timeout") ?? 15_000;
  const cwd = getStringFlag(parsed.flags, "cwd");

  if (url) {
    const headers = parseHeaders(getMultiStringFlag(parsed.flags, "header"));
    return McpClient.fromHttp(
      { url, headers, defaultTimeoutMs: timeoutMs },
      { defaultTimeoutMs: timeoutMs }
    );
  }

  if (cassettePath) {
    const cassette = await readCassette(cassettePath);
    return new McpClient({
      transport: new CassetteReplayTransport(cassette),
      defaultTimeoutMs: timeoutMs,
    });
  }

  if (parsed.passthroughCommand.length > 0) {
    const [cmd, ...args] = parsed.passthroughCommand;
    if (!cmd) {
      throw new Error("Missing server command after --");
    }
    return McpClient.fromStdio(
      { command: cmd, args, cwd, defaultTimeoutMs: timeoutMs },
      { defaultTimeoutMs: timeoutMs }
    );
  }

  throw new Error(
    "No MCP server target specified. Pass `-- <command> [args...]`, `--url <http://...>`, or `--cassette <file>`."
  );
}

async function writeTextFile(filePath: string, content: string): Promise<void> {
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, content, "utf8");
}

async function loadTargetSnapshot(parsed: ParsedArgs): Promise<McpLockfile> {
  const snapshotPath = getStringFlag(parsed.flags, "snapshot");
  if (snapshotPath) {
    return readLockfile(snapshotPath);
  }
  const client = await createClientFromArgs(parsed);
  try {
    return await captureSnapshot(client);
  } finally {
    await client.close();
  }
}

async function cmdSnapshot(parsed: ParsedArgs): Promise<CliResult> {
  const client = await createClientFromArgs(parsed);
  try {
    const lockfile = await captureSnapshot(client);
    const outPath = getStringFlag(parsed.flags, "output") ?? "mcp-lock.json";
    if (getBoolFlag(parsed.flags, "stdout")) {
      return { exitCode: 0, stdout: serializeLockfile(lockfile) };
    }
    await writeLockfile(outPath, lockfile);
    return {
      exitCode: 0,
      stdout: `Snapshot written to ${outPath} (${Object.keys(lockfile.tools).length} tools, ${Object.keys(lockfile.resources).length} resources, ${Object.keys(lockfile.prompts).length} prompts, hash=${lockfile.integrity.serverHash.slice(0, 19)})\n`,
    };
  } finally {
    await client.close();
  }
}

async function cmdDiff(parsed: ParsedArgs): Promise<CliResult> {
  const baselinePath = getStringFlag(parsed.flags, "lockfile") ?? parsed.positionals[0];
  if (!baselinePath) {
    throw new Error("diff requires a baseline lockfile via --lockfile <path> or first positional argument");
  }
  const baseline = await readLockfile(baselinePath);

  const againstPath = getStringFlag(parsed.flags, "against") ?? parsed.positionals[1];
  const current = againstPath
    ? await readLockfile(againstPath)
    : await loadTargetSnapshot(parsed);

  const diff = diffLockfiles(baseline, current);
  const format = parseFormat(getStringFlag(parsed.flags, "format"), "terminal");
  const allowSuspicious = getBoolFlag(parsed.flags, "allow-suspicious");

  let rendered: string;
  if (format === "json") {
    rendered = `${JSON.stringify(diff, null, 2)}\n`;
  } else if (format === "markdown") {
    rendered = `${formatDiffMarkdown(diff)}\n`;
  } else if (format === "sarif") {
    rendered = formatSarifJson(
      {
        security: {
          riskScore: 0,
          passed: true,
          failOn: "HIGH",
          counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
          findings: [],
          scannedEntities: {
            tools: Object.keys(current.tools).length,
            resources: Object.keys(current.resources).length,
            prompts: Object.keys(current.prompts).length,
          },
        },
        diff,
      },
      { artifactUri: baselinePath }
    );
  } else {
    rendered = `${formatDiffTerminal(diff, { color: colorOption(parsed.flags) })}\n`;
  }

  const outPath = getStringFlag(parsed.flags, "output");
  if (outPath) {
    await writeTextFile(outPath, rendered);
  }

  const failed = diff.hasBreaking || (diff.hasSuspicious && !allowSuspicious);
  return {
    exitCode: failed ? 1 : 0,
    stdout: outPath ? undefined : rendered,
  };
}

async function cmdAudit(parsed: ParsedArgs): Promise<CliResult> {
  const lockfilePath = getStringFlag(parsed.flags, "lockfile");
  const baselineLockfile = lockfilePath ? await readLockfile(lockfilePath) : undefined;
  const contractsPath = getStringFlag(parsed.flags, "contracts");
  const contractsSuite = contractsPath ? await loadContractSuite(contractsPath) : undefined;
  const snapshotPath = getStringFlag(parsed.flags, "snapshot");

  const auditOpts = {
    baselineLockfile,
    allowSuspiciousDiff: getBoolFlag(parsed.flags, "allow-suspicious"),
    failOn: parseSeverity(getStringFlag(parsed.flags, "fail-on")),
    maxTokens: getNumberFlag(parsed.flags, "max-tokens"),
    maxToolTokens: getNumberFlag(parsed.flags, "max-tool-tokens"),
    ambiguityThreshold: getNumberFlag(parsed.flags, "ambiguity-threshold"),
    failOnAmbiguity: getBoolFlag(parsed.flags, "fail-on-ambiguity"),
  };

  let report;
  if (snapshotPath) {
    const snap = await readLockfile(snapshotPath);
    report = await runAuditFromSnapshot(snap, auditOpts);
  } else {
    const client = await createClientFromArgs(parsed);
    try {
      const doFuzz = getBoolFlag(parsed.flags, "fuzz");
      report = await runAudit(client, {
        ...auditOpts,
        contracts: contractsSuite,
        fuzz: doFuzz
          ? {
              seed: getNumberFlag(parsed.flags, "seed") ?? 1337,
              strictValidation: getBoolFlag(parsed.flags, "strict-validation"),
              timeoutMs: getNumberFlag(parsed.flags, "timeout") ?? 3_000,
              maxCasesPerTool: getNumberFlag(parsed.flags, "max-cases") ?? 24,
            }
          : false,
      });
    } finally {
      await client.close();
    }
  }

  // Optional sidecar artifacts
  const sarifOut = getStringFlag(parsed.flags, "sarif-out");
  if (sarifOut) {
    await writeTextFile(
      sarifOut,
      formatSarifJson({ security: report.security, diff: report.diff }, { artifactUri: lockfilePath ?? "mcp-lock.json" })
    );
  }
  const htmlOut = getStringFlag(parsed.flags, "html-out");
  if (htmlOut) {
    await writeTextFile(htmlOut, generateHtmlReport(report));
  }
  const mdOut = getStringFlag(parsed.flags, "markdown-out");
  if (mdOut) {
    await writeTextFile(mdOut, `${formatAuditMarkdown(report)}\n`);
  }
  const jsonOut = getStringFlag(parsed.flags, "json-out");
  if (jsonOut) {
    await writeTextFile(jsonOut, `${JSON.stringify(report, null, 2)}\n`);
  }

  const format = parseFormat(getStringFlag(parsed.flags, "format"), "terminal");
  const primary = formatAuditReport(report, format, {
    color: colorOption(parsed.flags),
    artifactUri: lockfilePath ?? "mcp-lock.json",
  });

  const outPath = getStringFlag(parsed.flags, "output");
  if (outPath) {
    await writeTextFile(outPath, primary.endsWith("\n") ? primary : `${primary}\n`);
  }

  return {
    exitCode: report.exitCode,
    stdout: outPath ? undefined : primary.endsWith("\n") ? primary : `${primary}\n`,
  };
}

async function cmdBudget(parsed: ParsedArgs): Promise<CliResult> {
  const snapshot = await loadTargetSnapshot(parsed);
  const budget = auditBudget(snapshot, {
    maxTokens: getNumberFlag(parsed.flags, "max-tokens"),
    maxToolTokens: getNumberFlag(parsed.flags, "max-tool-tokens"),
    ambiguityThreshold: getNumberFlag(parsed.flags, "ambiguity-threshold"),
    failOnAmbiguity: getBoolFlag(parsed.flags, "fail-on-ambiguity"),
  });

  const format = parseFormat(getStringFlag(parsed.flags, "format"), "terminal");
  const rendered =
    format === "json"
      ? `${JSON.stringify(budget, null, 2)}\n`
      : `${formatBudgetTerminal(budget, { color: colorOption(parsed.flags) })}\n`;

  const outPath = getStringFlag(parsed.flags, "output");
  if (outPath) {
    await writeTextFile(outPath, rendered);
  }

  return {
    exitCode: budget.withinBudget ? 0 : 1,
    stdout: outPath ? undefined : rendered,
  };
}

async function cmdFuzz(parsed: ParsedArgs): Promise<CliResult> {
  const client = await createClientFromArgs(parsed);
  try {
    const toolsRaw = getStringFlag(parsed.flags, "tools");
    const toolFilter = toolsRaw
      ? toolsRaw
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean)
      : undefined;

    const report = await fuzzServer(client, {
      seed: getNumberFlag(parsed.flags, "seed") ?? 1337,
      strictValidation: getBoolFlag(parsed.flags, "strict-validation"),
      timeoutMs: getNumberFlag(parsed.flags, "timeout") ?? 3_000,
      maxCasesPerTool: getNumberFlag(parsed.flags, "max-cases") ?? 24,
      toolFilter,
    });

    const format = parseFormat(getStringFlag(parsed.flags, "format"), "terminal");
    const rendered =
      format === "json"
        ? `${JSON.stringify(report, null, 2)}\n`
        : `${formatFuzzTerminal(report, { color: colorOption(parsed.flags) })}\n`;

    const outPath = getStringFlag(parsed.flags, "output");
    if (outPath) {
      await writeTextFile(outPath, rendered);
    }

    return {
      exitCode: report.failedCases === 0 ? 0 : 1,
      stdout: outPath ? undefined : rendered,
    };
  } finally {
    await client.close();
  }
}

async function cmdRecord(parsed: ParsedArgs): Promise<CliResult> {
  const outPath = getStringFlag(parsed.flags, "output") ?? "session.cassette.json";
  const contractsPath = getStringFlag(parsed.flags, "contracts");
  const calls: RecordCallSpec[] = [];

  if (contractsPath) {
    const suite = await loadContractSuite(contractsPath);
    for (const c of suite.cases) {
      calls.push({ tool: c.tool, arguments: c.arguments ?? {} });
    }
  }

  for (const rawCall of getMultiStringFlag(parsed.flags, "call")) {
    const sep = rawCall.indexOf(":");
    if (sep === -1) {
      calls.push({ tool: rawCall.trim(), arguments: {} });
    } else {
      const tool = rawCall.slice(0, sep).trim();
      const argsJson = rawCall.slice(sep + 1).trim();
      calls.push({
        tool,
        arguments: argsJson ? (JSON.parse(argsJson) as Record<string, unknown>) : {},
      });
    }
  }

  const client = await createClientFromArgs(parsed);
  const { cassette } = await recordSession(client.transport, {
    calls,
    timeoutMs: getNumberFlag(parsed.flags, "timeout") ?? 15_000,
  });

  await writeCassette(outPath, cassette);
  return {
    exitCode: 0,
    stdout: `Recorded ${cassette.entries.length} JSON-RPC interactions from ${cassette.server.name}@${cassette.server.version} to ${outPath}\n`,
  };
}

async function cmdReplay(parsed: ParsedArgs): Promise<CliResult> {
  const cassettePath = getStringFlag(parsed.flags, "cassette") ?? parsed.positionals[0];
  if (!cassettePath) {
    throw new Error("replay requires a cassette file path (positional argument or --cassette <file>)");
  }
  const cassette = await readCassette(cassettePath);
  const strictSequence = getBoolFlag(parsed.flags, "strict-sequence");
  const contractsPath = getStringFlag(parsed.flags, "contracts");

  // Mode 1: Run declarative contract tests offline against the cassette
  if (contractsPath) {
    const suite = await loadContractSuite(contractsPath);
    const client = new McpClient({
      transport: new CassetteReplayTransport(cassette, { strictSequence }),
    });
    try {
      const result = await runContractSuite(client, suite);
      const format = parseFormat(getStringFlag(parsed.flags, "format"), "terminal");
      const rendered =
        format === "json"
          ? `${JSON.stringify(result, null, 2)}\n`
          : `${formatContractTerminal(result, { color: colorOption(parsed.flags) })}\n`;
      return {
        exitCode: result.failed === 0 ? 0 : 1,
        stdout: rendered,
      };
    } finally {
      await client.close();
    }
  }

  // Mode 2: Start HTTP mock replay server
  if (getBoolFlag(parsed.flags, "http") || getStringFlag(parsed.flags, "port")) {
    const port = getNumberFlag(parsed.flags, "port") ?? 8787;
    const host = getStringFlag(parsed.flags, "host") ?? "127.0.0.1";
    const sse = getBoolFlag(parsed.flags, "sse");
    const handle = await startCassetteHttpServer(cassette, { host, port, sse, strictSequence });
    process.stderr.write(
      `mcp-ratchet HTTP replay server listening on ${handle.url} (${cassette.entries.length} entries, sse=${String(sse)})\n`
    );
    await new Promise<void>((resolve) => {
      const stop = () => {
        void handle.close().finally(resolve);
      };
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
    return { exitCode: 0 };
  }

  // Mode 3: Standalone stdio mock replay server
  await serveCassetteStdio(cassette, { strictSequence });
  return { exitCode: 0 };
}

async function cmdReport(parsed: ParsedArgs): Promise<CliResult> {
  const lockfilePath = getStringFlag(parsed.flags, "lockfile");
  const baselineLockfile = lockfilePath ? await readLockfile(lockfilePath) : undefined;
  const snapshot = await loadTargetSnapshot(parsed);
  const report = await runAuditFromSnapshot(snapshot, {
    baselineLockfile,
    failOn: parseSeverity(getStringFlag(parsed.flags, "fail-on")),
    maxTokens: getNumberFlag(parsed.flags, "max-tokens"),
    maxToolTokens: getNumberFlag(parsed.flags, "max-tool-tokens"),
    failOnAmbiguity: getBoolFlag(parsed.flags, "fail-on-ambiguity"),
  });

  const outDir = getStringFlag(parsed.flags, "out-dir");
  if (outDir) {
    await mkdir(outDir, { recursive: true });
    await Promise.all([
      writeTextFile(join(outDir, "audit.html"), generateHtmlReport(report)),
      writeTextFile(
        join(outDir, "audit.sarif"),
        formatSarifJson(
          { security: report.security, diff: report.diff },
          { artifactUri: lockfilePath ?? "mcp-lock.json" }
        )
      ),
      writeTextFile(join(outDir, "audit.md"), `${formatAuditMarkdown(report)}\n`),
      writeTextFile(join(outDir, "audit.json"), `${JSON.stringify(report, null, 2)}\n`),
    ]);
    return {
      exitCode: 0,
      stdout: `Wrote audit bundle to ${outDir}/ (audit.html, audit.sarif, audit.md, audit.json)\n`,
    };
  }

  const outPath = getStringFlag(parsed.flags, "output");
  const inferredFormat: ReportFormat = outPath?.endsWith(".html")
    ? "html"
    : outPath?.endsWith(".sarif")
      ? "sarif"
      : outPath?.endsWith(".md")
        ? "markdown"
        : outPath?.endsWith(".json")
          ? "json"
          : "html";

  const format = parseFormat(getStringFlag(parsed.flags, "format"), inferredFormat);
  const rendered = formatAuditReport(report, format, {
    color: colorOption(parsed.flags),
    artifactUri: lockfilePath ?? "mcp-lock.json",
  });

  if (outPath) {
    await writeTextFile(outPath, rendered.endsWith("\n") ? rendered : `${rendered}\n`);
    return {
      exitCode: 0,
      stdout: `Report (${format}) written to ${outPath}\n`,
    };
  }

  return {
    exitCode: 0,
    stdout: rendered.endsWith("\n") ? rendered : `${rendered}\n`,
  };
}

export async function runCli(argv: string[]): Promise<CliResult> {
  try {
    const parsed = parseCliArgs(argv);

    if (getBoolFlag(parsed.flags, "version") && !parsed.command) {
      return { exitCode: 0, stdout: `${RATCHET_VERSION}\n` };
    }
    if (!parsed.command || parsed.command === "help" || getBoolFlag(parsed.flags, "help")) {
      return { exitCode: 0, stdout: HELP_TEXT };
    }

    switch (parsed.command) {
      case "snapshot":
        return await cmdSnapshot(parsed);
      case "diff":
        return await cmdDiff(parsed);
      case "audit":
        return await cmdAudit(parsed);
      case "budget":
        return await cmdBudget(parsed);
      case "fuzz":
        return await cmdFuzz(parsed);
      case "record":
        return await cmdRecord(parsed);
      case "replay":
        return await cmdReplay(parsed);
      case "report":
        return await cmdReport(parsed);
      default:
        return {
          exitCode: 2,
          stderr: `Unknown command "${parsed.command}". Run "mcp-ratchet --help" for usage.\n`,
        };
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      exitCode: 2,
      stderr: `mcp-ratchet error: ${msg}\n`,
    };
  }
}
