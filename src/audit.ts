import type {
  AuditReport,
  ContractSuite,
  McpLockfile,
  SecuritySeverity,
} from "./types.js";
import type { McpClient } from "./transport/index.js";
import { captureSnapshot } from "./lockfile/snapshot.js";
import { diffLockfiles } from "./lockfile/diff.js";
import { scanSnapshot } from "./security/scanner.js";
import { auditBudget } from "./budget/auditor.js";
import { fuzzServer, type FuzzOptions } from "./cassette/fuzzer.js";
import { runContractSuite } from "./cassette/contracts.js";
import { RATCHET_VERSION } from "./version.js";

export interface RunAuditOptions {
  baselineLockfile?: McpLockfile;
  allowSuspiciousDiff?: boolean;
  failOn?: SecuritySeverity;
  maxTokens?: number;
  maxToolTokens?: number;
  ambiguityThreshold?: number;
  failOnAmbiguity?: boolean;
  fuzz?: boolean | FuzzOptions;
  contracts?: ContractSuite;
}

/**
 * Evaluates all requested gates (lockfile diff, rug-pull security scan,
 * context-tax budget & ambiguity audit, plus optional fuzzer & contracts)
 * and returns a unified CI-ready AuditReport.
 */
export async function runAuditFromSnapshot(
  snapshot: McpLockfile,
  options: Omit<RunAuditOptions, "fuzz" | "contracts"> = {}
): Promise<AuditReport> {
  const start = performance.now();
  const security = scanSnapshot(snapshot, { failOn: options.failOn ?? "HIGH" });
  const budget = auditBudget(snapshot, {
    maxTokens: options.maxTokens,
    maxToolTokens: options.maxToolTokens,
    ambiguityThreshold: options.ambiguityThreshold,
    failOnAmbiguity: options.failOnAmbiguity,
  });
  const diff = options.baselineLockfile
    ? diffLockfiles(options.baselineLockfile, snapshot)
    : undefined;

  const failureReasons: string[] = [];
  if (!security.passed) {
    failureReasons.push(
      `Security scan failed (risk ${security.riskScore}/100; findings at or above ${security.failOn})`
    );
  }
  if (!budget.withinBudget) {
    if (budget.overflowTokens > 0 && budget.maxTokens !== undefined) {
      failureReasons.push(
        `Context-tax budget exceeded: ${budget.totalTokens} tokens > ${budget.maxTokens} max (+${budget.overflowTokens})`
      );
    }
    if (budget.tools.some((t) => t.exceedsToolBudget) && budget.maxToolTokens !== undefined) {
      failureReasons.push(`One or more tools exceeded per-tool budget (${budget.maxToolTokens} tokens)`);
    }
    if (options.failOnAmbiguity && budget.ambiguousPairs.length > 0) {
      failureReasons.push(
        `Detected ${budget.ambiguousPairs.length} ambiguous/confusable tool pair(s)`
      );
    }
  }
  if (diff) {
    if (diff.hasBreaking) {
      failureReasons.push(`Lockfile drift: ${diff.counts.BREAKING} BREAKING change(s) detected`);
    }
    if (diff.hasSuspicious && !options.allowSuspiciousDiff) {
      failureReasons.push(
        `Lockfile drift: ${diff.counts.SUSPICIOUS} SUSPICIOUS rug-pull mutation(s) detected`
      );
    }
  }

  const passed = failureReasons.length === 0;
  const durationMs = Math.round((performance.now() - start) * 100) / 100;

  return {
    ratchetVersion: RATCHET_VERSION,
    auditedAt: new Date().toISOString(),
    durationMs,
    passed,
    exitCode: passed ? 0 : 1,
    failureReasons,
    snapshot,
    ...(diff !== undefined ? { diff } : {}),
    security,
    budget,
  };
}

export async function runAudit(
  client: McpClient,
  options: RunAuditOptions = {}
): Promise<AuditReport> {
  const start = performance.now();
  const snapshot = await captureSnapshot(client);
  const baseReport = await runAuditFromSnapshot(snapshot, options);

  const failureReasons = [...baseReport.failureReasons];
  let fuzz = baseReport.fuzz;
  let contracts = baseReport.contracts;

  if (options.contracts) {
    contracts = await runContractSuite(client, options.contracts);
    if (contracts.failed > 0) {
      failureReasons.push(
        `Contract suite "${contracts.suiteName}" failed (${contracts.failed}/${contracts.total} cases failed)`
      );
    }
  }

  if (options.fuzz) {
    const fuzzOpts = typeof options.fuzz === "object" ? options.fuzz : {};
    fuzz = await fuzzServer(client, fuzzOpts);
    if (fuzz.failedCases > 0) {
      failureReasons.push(
        `Schema boundary fuzzer detected ${fuzz.failedCases} failure(s) (${fuzz.countsByOutcome.crash} crash, ${fuzz.countsByOutcome.timeout} timeout, ${fuzz.countsByOutcome["validation-bypass"]} validation-bypass)`
      );
    }
  }

  const passed = failureReasons.length === 0;
  const durationMs = Math.round((performance.now() - start) * 100) / 100;

  return {
    ...baseReport,
    durationMs,
    passed,
    exitCode: passed ? 0 : 1,
    failureReasons,
    ...(fuzz !== undefined ? { fuzz } : {}),
    ...(contracts !== undefined ? { contracts } : {}),
  };
}
