import type {
  AuditReport,
  BudgetReport,
  ContractRunReport,
  DiffReport,
  DiffSeverity,
  FuzzReport,
  SecurityReport,
  SecuritySeverity,
} from "../types.js";

export interface TerminalFormatOptions {
  color?: boolean;
}

class Ansi {
  private readonly enabled: boolean;

  constructor(enabled: boolean) {
    this.enabled = enabled;
  }

  private wrap(code: string, text: string): string {
    return this.enabled ? `\u001b[${code}m${text}\u001b[0m` : text;
  }

  bold(t: string): string {
    return this.wrap("1", t);
  }
  dim(t: string): string {
    return this.wrap("2", t);
  }
  red(t: string): string {
    return this.wrap("31", t);
  }
  green(t: string): string {
    return this.wrap("32", t);
  }
  yellow(t: string): string {
    return this.wrap("33", t);
  }
  blue(t: string): string {
    return this.wrap("34", t);
  }
  magenta(t: string): string {
    return this.wrap("35", t);
  }
  cyan(t: string): string {
    return this.wrap("36", t);
  }
  bgRed(t: string): string {
    return this.wrap("41;97;1", t);
  }
  bgGreen(t: string): string {
    return this.wrap("42;30;1", t);
  }
  bgYellow(t: string): string {
    return this.wrap("43;30;1", t);
  }
}

function shouldUseColor(explicit?: boolean): boolean {
  if (explicit !== undefined) return explicit;
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR !== undefined) return true;
  return Boolean(process.stdout.isTTY);
}

function padRight(text: string, width: number): string {
  return text.length >= width ? text : text + " ".repeat(width - text.length);
}

function padLeft(text: string, width: number): string {
  return text.length >= width ? text : " ".repeat(width - text.length) + text;
}

function bar(fraction: number, width = 18): string {
  const clamped = Math.max(0, Math.min(1, fraction));
  const filled = Math.round(clamped * width);
  return "█".repeat(filled) + "░".repeat(width - filled);
}

function secBadge(ansi: Ansi, sev: SecuritySeverity): string {
  switch (sev) {
    case "CRITICAL":
      return ansi.bgRed(" CRITICAL ");
    case "HIGH":
      return ansi.red(ansi.bold("HIGH    "));
    case "MEDIUM":
      return ansi.yellow("MEDIUM  ");
    case "LOW":
      return ansi.cyan("LOW     ");
  }
}

function diffBadge(ansi: Ansi, sev: DiffSeverity): string {
  switch (sev) {
    case "BREAKING":
      return ansi.bgRed(" BREAKING   ");
    case "SUSPICIOUS":
      return ansi.bgYellow(" SUSPICIOUS ");
    case "MINOR":
      return ansi.cyan(" MINOR      ");
    case "PATCH":
      return ansi.dim(" PATCH      ");
  }
}

export function formatDiffTerminal(diff: DiffReport, options: TerminalFormatOptions = {}): string {
  const ansi = new Ansi(shouldUseColor(options.color));
  const lines: string[] = [];

  lines.push(ansi.bold("Contract Lockfile Diff"));
  lines.push(
    `  Baseline : ${diff.baselineServer.name}@${diff.baselineServer.version} (${ansi.dim(diff.baselineServer.serverHash.slice(0, 19))})`
  );
  lines.push(
    `  Current  : ${diff.currentServer.name}@${diff.currentServer.version} (${ansi.dim(diff.currentServer.serverHash.slice(0, 19))})`
  );
  lines.push(
    `  Summary  : ${ansi.red(`${diff.counts.BREAKING} breaking`)} · ${ansi.yellow(
      `${diff.counts.SUSPICIOUS} suspicious`
    )} · ${ansi.cyan(`${diff.counts.MINOR} minor`)} · ${ansi.dim(
      `${diff.counts.PATCH} patch`
    )}  (recommended semver: ${ansi.bold(diff.recommendedBump)})`
  );

  if (diff.changes.length === 0) {
    lines.push(`  ${ansi.green("✓")} No contract drift detected.`);
    return lines.join("\n");
  }

  lines.push("");
  for (const ch of diff.changes) {
    lines.push(`  ${diffBadge(ansi, ch.severity)} ${ansi.bold(ch.code)} ${ansi.dim(ch.path)}`);
    lines.push(`    ${ch.message}`);
  }
  return lines.join("\n");
}

export function formatSecurityTerminal(
  sec: SecurityReport,
  options: TerminalFormatOptions = {}
): string {
  const ansi = new Ansi(shouldUseColor(options.color));
  const lines: string[] = [];

  const scoreStr =
    sec.riskScore >= 50
      ? ansi.red(ansi.bold(`${sec.riskScore}/100`))
      : sec.riskScore > 0
        ? ansi.yellow(ansi.bold(`${sec.riskScore}/100`))
        : ansi.green(ansi.bold("0/100"));

  lines.push(
    `${ansi.bold("Security & Rug-Pull Scan")}  Risk Score: ${scoreStr}  (${ansi.red(
      `${sec.counts.CRITICAL} critical`
    )} · ${ansi.magenta(`${sec.counts.HIGH} high`)} · ${ansi.yellow(
      `${sec.counts.MEDIUM} medium`
    )} · ${ansi.cyan(`${sec.counts.LOW} low`)})`
  );

  if (sec.findings.length === 0) {
    lines.push(
      `  ${ansi.green("✓")} Clean across ${sec.scannedEntities.tools} tools, ${sec.scannedEntities.resources} resources, ${sec.scannedEntities.prompts} prompts.`
    );
    return lines.join("\n");
  }

  lines.push("");
  for (const f of sec.findings) {
    lines.push(`  ${secBadge(ansi, f.severity)} ${ansi.bold(f.ruleId)} ${ansi.dim(f.location)}`);
    lines.push(`    ${f.message}`);
    if (f.decodedPayload) {
      lines.push(`    ${ansi.red("Decoded hidden payload:")} ${JSON.stringify(f.decodedPayload)}`);
    } else if (f.evidence) {
      lines.push(`    ${ansi.dim("Evidence:")} ${f.evidence}`);
    }
  }
  return lines.join("\n");
}

export function formatBudgetTerminal(
  budget: BudgetReport,
  options: TerminalFormatOptions = {}
): string {
  const ansi = new Ansi(shouldUseColor(options.color));
  const lines: string[] = [];

  const status = budget.withinBudget
    ? ansi.green("WITHIN BUDGET")
    : ansi.red(`OVERFLOW (+${budget.overflowTokens} tokens)`);
  const limitLabel = budget.maxTokens !== undefined ? ` / ${budget.maxTokens} max` : "";

  lines.push(
    `${ansi.bold("Context-Tax Budget Audit")}  ${ansi.bold(`${budget.totalTokens} tokens`)}${limitLabel}  [${status}]`
  );
  lines.push(
    `  Window tax : 8k=${budget.contextWindowShares.window8k}% · 32k=${budget.contextWindowShares.window32k}% · 128k=${budget.contextWindowShares.window128k}% · 200k=${budget.contextWindowShares.window200k}%`
  );
  lines.push(
    `  Breakdown  : tools=${budget.toolsTokens} · resources=${budget.resourcesTokens} · prompts=${budget.promptsTokens} · framing=${budget.framingOverheadTokens}${
      budget.instructionsTokens > 0 ? ` · instructions=${budget.instructionsTokens}` : ""
    }`
  );

  if (budget.tools.length > 0) {
    lines.push("");
    const nameWidth = Math.max(16, ...budget.tools.map((t) => Math.min(28, t.name.length + 2)));
    lines.push(
      `  ${ansi.dim(
        `${padRight("TOOL", nameWidth)} ${padLeft("TOTAL", 7)} ${padLeft("DESC", 6)} ${padLeft("SCHEMA", 7)} ${padLeft("SHARE", 7)}  DISTRIBUTION`
      )}`
    );
    for (const tool of budget.tools) {
      const displayName =
        tool.name.length > nameWidth - 1 ? `${tool.name.slice(0, nameWidth - 2)}…` : tool.name;
      const ratio = tool.totalTokens / Math.max(1, budget.totalTokens);
      const coloredBar = tool.exceedsToolBudget
        ? ansi.red(bar(ratio, 16))
        : ansi.cyan(bar(ratio, 16));
      lines.push(
        `  ${padRight(displayName, nameWidth)} ${padLeft(String(tool.totalTokens), 7)} ${padLeft(
          String(tool.descriptionTokens),
          6
        )} ${padLeft(String(tool.schemaTokens), 7)} ${padLeft(
          `${tool.sharePercent.toFixed(1)}%`,
          7
        )}  ${coloredBar}`
      );
    }
  }

  if (budget.ambiguousPairs.length > 0) {
    lines.push("");
    lines.push(`  ${ansi.yellow(ansi.bold(`Ambiguous / Confusable Tool Pairs (${budget.ambiguousPairs.length}):`))}`);
    for (const pair of budget.ambiguousPairs) {
      lines.push(
        `    ${ansi.yellow("!")} ${ansi.bold(pair.toolA)} <-> ${ansi.bold(pair.toolB)}  similarity=${(
          pair.combinedScore * 100
        ).toFixed(0)}% (name=${(pair.nameSimilarity * 100).toFixed(0)}%, desc=${(
          pair.descriptionSimilarity * 100
        ).toFixed(0)}%, schema=${(pair.schemaOverlap * 100).toFixed(0)}%)`
      );
      if (pair.sharedKeywords.length > 0) {
        lines.push(`      ${ansi.dim(`shared: ${pair.sharedKeywords.join(", ")}`)}`);
      }
    }
  }

  if (budget.recommendations.length > 0) {
    lines.push("");
    lines.push(`  ${ansi.dim("Recommendations:")}`);
    for (const rec of budget.recommendations) {
      lines.push(`    • ${rec}`);
    }
  }

  return lines.join("\n");
}

export function formatFuzzTerminal(fuzz: FuzzReport, options: TerminalFormatOptions = {}): string {
  const ansi = new Ansi(shouldUseColor(options.color));
  const lines: string[] = [];

  const badge =
    fuzz.failedCases === 0
      ? ansi.bgGreen(" PASS ")
      : ansi.bgRed(` FAIL (${fuzz.failedCases} defects) `);
  lines.push(
    `${ansi.bold("Schema Boundary Fuzzer")}  ${badge}  ${fuzz.passedCases}/${fuzz.totalCases} passed across ${fuzz.toolsTested} tools in ${fuzz.durationMs}ms (seed=${fuzz.seed})`
  );
  lines.push(
    `  Outcomes : pass=${fuzz.countsByOutcome.pass} · crash=${fuzz.countsByOutcome.crash} · timeout=${fuzz.countsByOutcome.timeout} · protocol-error=${fuzz.countsByOutcome["protocol-error"]} · validation-bypass=${fuzz.countsByOutcome["validation-bypass"]}`
  );

  const failures = fuzz.results.filter((r) => r.outcome !== "pass");
  if (failures.length > 0) {
    lines.push("");
    for (const fail of failures) {
      lines.push(
        `  ${ansi.red(`[${fail.outcome.toUpperCase()}]`)} ${ansi.bold(fail.tool)} (${fail.category}) — ${fail.caseLabel}`
      );
      lines.push(`    ${ansi.dim(fail.detail)}`);
    }
  }

  return lines.join("\n");
}

export function formatContractTerminal(
  report: ContractRunReport,
  options: TerminalFormatOptions = {}
): string {
  const ansi = new Ansi(shouldUseColor(options.color));
  const lines: string[] = [];
  const badge = report.failed === 0 ? ansi.bgGreen(" PASS ") : ansi.bgRed(" FAIL ");

  lines.push(
    `${ansi.bold(`Contract Suite: ${report.suiteName}`)}  ${badge}  ${report.passed}/${report.total} passed (${report.durationMs}ms)`
  );
  for (const r of report.results) {
    const icon = r.passed ? ansi.green("✓") : ansi.red("✗");
    lines.push(`  ${icon} ${r.name} ${ansi.dim(`(${r.tool}, ${r.durationMs}ms)`)}`);
    for (const f of r.failures) {
      lines.push(`      ${ansi.red(f)}`);
    }
  }
  return lines.join("\n");
}

export function formatAuditTerminal(
  report: AuditReport,
  options: TerminalFormatOptions = {}
): string {
  const ansi = new Ansi(shouldUseColor(options.color));
  const verdict = report.passed ? ansi.bgGreen(" PASS ") : ansi.bgRed(" FAIL ");
  const sections: string[] = [];

  sections.push(
    [
      `${ansi.bold("mcp-ratchet")} ${ansi.dim(`v${report.ratchetVersion}`)}  ${verdict}  ${ansi.bold(
        `${report.snapshot.server.name}@${report.snapshot.server.version}`
      )} ${ansi.dim(`(${report.durationMs}ms)`)}`,
      `  Fingerprint: ${ansi.dim(report.snapshot.integrity.serverHash)}`,
    ].join("\n")
  );

  if (report.diff) {
    sections.push(formatDiffTerminal(report.diff, options));
  }
  sections.push(formatSecurityTerminal(report.security, options));
  sections.push(formatBudgetTerminal(report.budget, options));
  if (report.fuzz) {
    sections.push(formatFuzzTerminal(report.fuzz, options));
  }
  if (report.contracts) {
    sections.push(formatContractTerminal(report.contracts, options));
  }

  if (report.failureReasons.length > 0) {
    sections.push(
      [
        ansi.red(ansi.bold("CI Gate Failures:")),
        ...report.failureReasons.map((reason) => `  ${ansi.red("✗")} ${reason}`),
      ].join("\n")
    );
  }

  return sections.join("\n\n");
}
