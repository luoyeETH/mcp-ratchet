import type { BudgetReport, McpLockfile, ToolTokenBreakdown } from "../types.js";
import { detectAmbiguousTools } from "./similarity.js";
import { estimateJsonTokens, estimateTokens } from "./tokenizer.js";

export interface BudgetOptions {
  maxTokens?: number;
  maxToolTokens?: number;
  ambiguityThreshold?: number;
  failOnAmbiguity?: boolean;
}

// Per-tool JSON wrapper overhead injected into model tool-definition schemas.
const PER_TOOL_ENVELOPE_TOKENS = 18;
const BASE_ENVELOPE_TOKENS = 24;

function pct(part: number, whole: number): number {
  if (whole <= 0) return 0;
  return Math.round((part / whole) * 10000) / 100;
}

export function auditBudget(lockfile: McpLockfile, options: BudgetOptions = {}): BudgetReport {
  const lockedTools = Object.values(lockfile.tools);
  const rawToolBreakdowns: Array<Omit<ToolTokenBreakdown, "sharePercent">> = [];

  let toolsTokens = 0;
  for (const tool of lockedTools) {
    const nameTokens = estimateTokens(tool.name);
    const descriptionTokens = estimateTokens(tool.description);
    const schemaTokens =
      estimateJsonTokens(tool.inputSchema) +
      (tool.outputSchema ? estimateJsonTokens(tool.outputSchema) : 0);
    const totalTokens = nameTokens + descriptionTokens + schemaTokens;
    toolsTokens += totalTokens;

    const parameterCount = Object.keys(tool.inputSchema.properties ?? {}).length;
    rawToolBreakdowns.push({
      name: tool.name,
      nameTokens,
      descriptionTokens,
      schemaTokens,
      totalTokens,
      descriptionChars: tool.description.length,
      parameterCount,
      exceedsToolBudget:
        options.maxToolTokens !== undefined && totalTokens > options.maxToolTokens,
    });
  }

  let resourcesTokens = 0;
  for (const resource of Object.values(lockfile.resources)) {
    resourcesTokens +=
      estimateTokens(resource.uri) +
      estimateTokens(resource.name) +
      estimateTokens(resource.description) +
      6;
  }

  let promptsTokens = 0;
  for (const prompt of Object.values(lockfile.prompts)) {
    promptsTokens +=
      estimateTokens(prompt.name) +
      estimateTokens(prompt.description) +
      estimateJsonTokens(prompt.arguments) +
      8;
  }

  const instructionsTokens = lockfile.server.instructions
    ? estimateTokens(lockfile.server.instructions)
    : 0;
  const framingOverheadTokens =
    lockedTools.length > 0 ? BASE_ENVELOPE_TOKENS + lockedTools.length * PER_TOOL_ENVELOPE_TOKENS : 0;

  const totalTokens =
    toolsTokens + resourcesTokens + promptsTokens + instructionsTokens + framingOverheadTokens;

  const tools: ToolTokenBreakdown[] = rawToolBreakdowns
    .map((item) => ({
      ...item,
      sharePercent: pct(item.totalTokens, Math.max(1, totalTokens)),
    }))
    .sort((a, b) => b.totalTokens - a.totalTokens);

  const ambiguousPairs = detectAmbiguousTools(lockedTools, options.ambiguityThreshold ?? 0.44);

  const overflowTokens =
    options.maxTokens !== undefined && totalTokens > options.maxTokens
      ? totalTokens - options.maxTokens
      : 0;

  const anyToolExceeds = tools.some((t) => t.exceedsToolBudget);
  const ambiguityFails = Boolean(options.failOnAmbiguity && ambiguousPairs.length > 0);
  const withinBudget = overflowTokens === 0 && !anyToolExceeds && !ambiguityFails;

  const recommendations: string[] = [];
  if (overflowTokens > 0 && options.maxTokens !== undefined) {
    recommendations.push(
      `Reduce server context footprint by at least ${overflowTokens} tokens to fit within the ${options.maxTokens}-token ceiling.`
    );
  }
  const topHog = tools[0];
  if (topHog && topHog.descriptionTokens >= 120) {
    recommendations.push(
      `Tool "${topHog.name}" spends ${topHog.descriptionTokens} tokens in prose description alone (${topHog.sharePercent}% of server tax); trim boilerplate examples.`
    );
  }
  if (anyToolExceeds && options.maxToolTokens !== undefined) {
    const offending = tools.filter((t) => t.exceedsToolBudget).map((t) => t.name);
    recommendations.push(
      `Tools exceeding per-tool budget (${options.maxToolTokens} tokens): ${offending.join(", ")}.`
    );
  }
  for (const pair of ambiguousPairs.slice(0, 3)) {
    recommendations.push(
      `Disambiguate or merge "${pair.toolA}" and "${pair.toolB}" (similarity ${(pair.combinedScore * 100).toFixed(0)}%) to prevent LLM tool-selection confusion.`
    );
  }

  return {
    totalTokens,
    toolsTokens,
    resourcesTokens,
    promptsTokens,
    framingOverheadTokens,
    instructionsTokens,
    ...(options.maxTokens !== undefined ? { maxTokens: options.maxTokens } : {}),
    ...(options.maxToolTokens !== undefined ? { maxToolTokens: options.maxToolTokens } : {}),
    withinBudget,
    overflowTokens,
    contextWindowShares: {
      window8k: pct(totalTokens, 8_192),
      window32k: pct(totalTokens, 32_768),
      window128k: pct(totalTokens, 128_000),
      window200k: pct(totalTokens, 200_000),
    },
    tools,
    ambiguousPairs,
    recommendations,
  };
}
