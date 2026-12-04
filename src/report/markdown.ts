import type { AuditReport, DiffReport } from "../types.js";

function escapeMd(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatDiffMarkdown(diff: DiffReport): string {
  const lines: string[] = [];
  lines.push("### Contract Lockfile Diff");
  lines.push("");
  lines.push(
    `- **Baseline:** \`${diff.baselineServer.name}@${diff.baselineServer.version}\` (\`${diff.baselineServer.serverHash.slice(0, 19)}\`)`
  );
  lines.push(
    `- **Current:** \`${diff.currentServer.name}@${diff.currentServer.version}\` (\`${diff.currentServer.serverHash.slice(0, 19)}\`)`
  );
  lines.push(
    `- **Recommended SemVer Bump:** \`${diff.recommendedBump}\` (${diff.counts.BREAKING} breaking, ${diff.counts.SUSPICIOUS} suspicious, ${diff.counts.MINOR} minor, ${diff.counts.PATCH} patch)`
  );
  lines.push("");

  if (diff.changes.length === 0) {
    lines.push("No contract drift detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Code | Path | Details |");
  lines.push("| :--- | :--- | :--- | :--- |");
  for (const ch of diff.changes) {
    lines.push(
      `| **${ch.severity}** | \`${ch.code}\` | \`${escapeMd(ch.path)}\` | ${escapeMd(ch.message)} |`
    );
  }
  return lines.join("\n");
}

export function formatAuditMarkdown(report: AuditReport): string {
  const lines: string[] = [];
  const badge = report.passed ? "PASS" : "FAIL";
  const server = report.snapshot.server;

  lines.push(`## mcp-ratchet Audit — ${badge}`);
  lines.push("");
  lines.push(
    `**Server:** \`${server.name}@${server.version}\` | **Protocol:** \`${server.protocolVersion}\` | **Fingerprint:** \`${report.snapshot.integrity.serverHash.slice(0, 23)}\` | **Elapsed:** ${report.durationMs}ms`
  );
  lines.push("");

  lines.push("| Gate | Result | Summary |");
  lines.push("| :--- | :--- | :--- |");
  lines.push(
    `| **Security & Rug-Pull** | ${report.security.passed ? "PASS" : "FAIL"} | Risk **${report.security.riskScore}/100** (${report.security.counts.CRITICAL} critical, ${report.security.counts.HIGH} high, ${report.security.counts.MEDIUM} medium, ${report.security.counts.LOW} low) |`
  );
  lines.push(
    `| **Context-Tax Budget** | ${report.budget.withinBudget ? "PASS" : "FAIL"} | **${report.budget.totalTokens} tokens** (${report.budget.contextWindowShares.window128k}% of 128k)${report.budget.maxTokens !== undefined ? ` / ceiling ${report.budget.maxTokens}` : ""} · ${report.budget.ambiguousPairs.length} ambiguous pair(s) |`
  );
  if (report.diff) {
    const diffPass = !report.diff.hasBreaking && !report.diff.hasSuspicious;
    lines.push(
      `| **Lockfile Drift** | ${diffPass ? "PASS" : "FAIL"} | ${report.diff.counts.BREAKING} breaking, ${report.diff.counts.SUSPICIOUS} suspicious, ${report.diff.counts.MINOR} minor (semver: \`${report.diff.recommendedBump}\`) |`
    );
  }
  if (report.fuzz) {
    lines.push(
      `| **Boundary Fuzzer** | ${report.fuzz.failedCases === 0 ? "PASS" : "FAIL"} | ${report.fuzz.passedCases}/${report.fuzz.totalCases} passed (${report.fuzz.countsByOutcome.crash} crashes, ${report.fuzz.countsByOutcome["validation-bypass"]} validation bypasses) |`
    );
  }

  if (report.failureReasons.length > 0) {
    lines.push("");
    lines.push("### Gate Failures");
    for (const reason of report.failureReasons) {
      lines.push(`- ${reason}`);
    }
  }

  if (report.security.findings.length > 0) {
    lines.push("");
    lines.push(
      `<details open><summary><strong>Security Findings (${report.security.findings.length})</strong></summary>`
    );
    lines.push("");
    lines.push("| Severity | Rule | Location | Finding |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const f of report.security.findings) {
      const payloadNote = f.decodedPayload
        ? ` — Decoded payload: \`${escapeMd(f.decodedPayload)}\``
        : "";
      lines.push(
        `| **${f.severity}** | \`${f.ruleId}\` | \`${escapeMd(f.location)}\` | ${escapeMd(f.message)}${payloadNote} |`
      );
    }
    lines.push("");
    lines.push("</details>");
  }

  if (report.diff) {
    lines.push("");
    lines.push(formatDiffMarkdown(report.diff));
  }

  lines.push("");
  lines.push(
    `<details><summary><strong>Context-Tax Breakdown (${report.budget.totalTokens} tokens across ${report.budget.tools.length} tools)</strong></summary>`
  );
  lines.push("");
  lines.push("| Tool | Total Tokens | Description | Schema | Share |");
  lines.push("| :--- | ---: | ---: | ---: | ---: |");
  for (const t of report.budget.tools) {
    lines.push(
      `| \`${escapeMd(t.name)}\` | ${t.totalTokens} | ${t.descriptionTokens} | ${t.schemaTokens} | ${t.sharePercent.toFixed(1)}% |`
    );
  }
  if (report.budget.ambiguousPairs.length > 0) {
    lines.push("");
    lines.push("**Confusable Tool Pairs:**");
    for (const p of report.budget.ambiguousPairs) {
      lines.push(
        `- \`${p.toolA}\` ↔ \`${p.toolB}\` (**${(p.combinedScore * 100).toFixed(0)}%** similarity — ${p.reason})`
      );
    }
  }
  lines.push("");
  lines.push("</details>");

  return lines.join("\n");
}
