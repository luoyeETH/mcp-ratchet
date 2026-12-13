import { resolve } from "node:path";
import {
  formatAuditTerminal,
  generateHtmlReport,
  McpClient,
  readLockfile,
  runAudit,
} from "../src/index.js";

/**
 * Programmatic SDK example: connects to a local MCP server over stdio,
 * verifies contract lockfile integrity, scans for prompt poisoning / rug pulls,
 * audits context-window token tax, and renders a dark-mode HTML report.
 */
async function main(): Promise<void> {
  const baseline = await readLockfile(resolve("fixtures/clean-server/mcp-lock.json"));
  const client = McpClient.fromStdio({
    command: "node",
    args: [resolve("fixtures/clean-server/server.mjs")],
  });

  try {
    const report = await runAudit(client, {
      baselineLockfile: baseline,
      maxTokens: 1000,
      failOn: "HIGH",
      failOnAmbiguity: true,
      fuzz: { seed: 1337, strictValidation: true },
    });

    process.stdout.write(`${formatAuditTerminal(report)}\n`);
    const html = generateHtmlReport(report);
    process.stdout.write(`\nGenerated single-file HTML report (${html.length} bytes)\n`);

    if (!report.passed) {
      process.exitCode = 1;
    }
  } finally {
    await client.close();
  }
}

void main();
