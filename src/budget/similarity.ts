import type { AmbiguityPair, LockedTool } from "../types.js";

const STOPWORDS = new Set([
  "a",
  "an",
  "the",
  "and",
  "or",
  "of",
  "to",
  "in",
  "for",
  "on",
  "with",
  "by",
  "from",
  "at",
  "is",
  "are",
  "be",
  "this",
  "that",
  "it",
  "as",
  "into",
  "using",
  "used",
  "use",
  "can",
  "will",
  "given",
  "return",
  "returns",
  "tool",
  "function",
]);

/**
 * Lightweight domain synonym canonicalizer so near-duplicate MCP tools like
 * `search_code` vs `find_code` or `list_directory` vs `list_files` are caught
 * deterministically without calling an LLM.
 */
const SYNONYM_CANONICAL: Record<string, string> = {
  find: "search",
  query: "search",
  lookup: "search",
  grep: "search",
  locate: "search",
  scan: "search",
  fetch: "get",
  read: "get",
  retrieve: "get",
  load: "get",
  inspect: "get",
  show: "get",
  view: "get",
  browse: "list",
  enumerate: "list",
  ls: "list",
  dir: "directory",
  dirs: "directory",
  folder: "directory",
  folders: "directory",
  directories: "directory",
  path: "file",
  paths: "file",
  files: "file",
  doc: "document",
  docs: "document",
  documents: "document",
  source: "code",
  codebase: "code",
  repo: "repository",
  repositories: "repository",
  remove: "delete",
  rm: "delete",
  erase: "delete",
  purge: "delete",
  drop: "delete",
  add: "create",
  new: "create",
  make: "create",
  open: "create",
  edit: "update",
  modify: "update",
  change: "update",
  patch: "update",
  set: "update",
  exec: "run",
  execute: "run",
  invoke: "run",
  ticket: "issue",
  tickets: "issue",
  issues: "issue",
  bug: "issue",
  msg: "message",
  messages: "message",
};

function stemSimple(word: string): string {
  let w = word.toLowerCase();
  if (w.length > 4 && w.endsWith("ies")) {
    w = `${w.slice(0, -3)}y`;
  } else if (w.length > 4 && w.endsWith("ing")) {
    w = w.slice(0, -3);
  } else if (w.length > 4 && w.endsWith("ed")) {
    w = w.slice(0, -2);
  } else if (w.length > 3 && w.endsWith("s") && !w.endsWith("ss")) {
    w = w.slice(0, -1);
  }
  return SYNONYM_CANONICAL[w] ?? w;
}

export function tokenizeIdentifier(raw: string): string[] {
  const split = raw
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[^A-Za-z0-9]+/g, " ")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter((token) => token.length > 1 && !STOPWORDS.has(token));
  return split.map(stemSimple);
}

function jaccard(setA: Set<string>, setB: Set<string>): number {
  if (setA.size === 0 && setB.size === 0) return 0;
  let intersection = 0;
  for (const item of setA) {
    if (setB.has(item)) intersection++;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function charTrigrams(text: string): Map<string, number> {
  const normalized = `  ${text.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim()}  `;
  const counts = new Map<string, number>();
  for (let i = 0; i <= normalized.length - 3; i++) {
    const tri = normalized.slice(i, i + 3);
    counts.set(tri, (counts.get(tri) ?? 0) + 1);
  }
  return counts;
}

function cosineTrigram(a: string, b: string): number {
  const vecA = charTrigrams(a);
  const vecB = charTrigrams(b);
  if (vecA.size === 0 || vecB.size === 0) return 0;

  let dot = 0;
  let magA = 0;
  let magB = 0;

  for (const [k, v] of vecA) {
    magA += v * v;
    const vb = vecB.get(k);
    if (vb !== undefined) dot += v * vb;
  }
  for (const v of vecB.values()) {
    magB += v * v;
  }

  const denom = Math.sqrt(magA) * Math.sqrt(magB);
  return denom === 0 ? 0 : dot / denom;
}

function extractParamTokens(tool: LockedTool): Set<string> {
  const props = tool.inputSchema.properties ?? {};
  const set = new Set<string>();
  for (const [key, schema] of Object.entries(props)) {
    for (const t of tokenizeIdentifier(key)) {
      set.add(t);
    }
    if (typeof schema.type === "string") {
      set.add(`type:${schema.type}`);
    }
  }
  return set;
}

function round3(n: number): number {
  return Math.round(n * 1000) / 1000;
}

export function detectAmbiguousTools(
  tools: LockedTool[],
  threshold = 0.44
): AmbiguityPair[] {
  const pairs: AmbiguityPair[] = [];

  for (let i = 0; i < tools.length; i++) {
    const a = tools[i];
    if (!a) continue;
    const aNameSet = new Set(tokenizeIdentifier(a.name));
    const aDescSet = new Set(tokenizeIdentifier(a.description));
    const aParamSet = extractParamTokens(a);

    for (let j = i + 1; j < tools.length; j++) {
      const b = tools[j];
      if (!b) continue;
      const bNameSet = new Set(tokenizeIdentifier(b.name));
      const bDescSet = new Set(tokenizeIdentifier(b.description));
      const bParamSet = extractParamTokens(b);

      const nameJaccard = jaccard(aNameSet, bNameSet);
      const nameTrigram = cosineTrigram(a.name.replace(/[_-]+/g, " "), b.name.replace(/[_-]+/g, " "));
      const nameSimilarity = 0.65 * nameJaccard + 0.35 * nameTrigram;

      const descJaccard = jaccard(aDescSet, bDescSet);
      const descTrigram = cosineTrigram(a.description, b.description);
      const descriptionSimilarity = 0.6 * descJaccard + 0.4 * descTrigram;

      const schemaOverlap = jaccard(aParamSet, bParamSet);

      const combinedScore =
        0.4 * nameSimilarity + 0.4 * descriptionSimilarity + 0.2 * schemaOverlap;

      if (combinedScore >= threshold) {
        const sharedKeywords = [
          ...new Set(
            [...aNameSet, ...aDescSet].filter((k) => bNameSet.has(k) || bDescSet.has(k))
          ),
        ]
          .sort()
          .slice(0, 8);

        const reasons: string[] = [];
        if (nameSimilarity >= 0.5) reasons.push("overlapping tool names/verbs");
        if (descriptionSimilarity >= 0.45) reasons.push("similar intent in descriptions");
        if (schemaOverlap >= 0.5) reasons.push("similar input parameters");
        if (reasons.length === 0) reasons.push("high combined lexical and schema overlap");

        pairs.push({
          toolA: a.name,
          toolB: b.name,
          combinedScore: round3(combinedScore),
          nameSimilarity: round3(nameSimilarity),
          descriptionSimilarity: round3(descriptionSimilarity),
          schemaOverlap: round3(schemaOverlap),
          sharedKeywords,
          reason: `Confusable routing pair due to ${reasons.join(", ")}`,
        });
      }
    }
  }

  pairs.sort((x, y) => y.combinedScore - x.combinedScore);
  return pairs;
}
