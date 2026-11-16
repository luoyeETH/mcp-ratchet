/**
 * Core domain types for mcp-ratchet.
 */

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  [key: string]: JsonValue | undefined;
}
export type JsonArray = JsonValue[];

export interface JsonSchema {
  $schema?: string;
  type?: string | string[];
  description?: string;
  title?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema | JsonSchema[];
  enum?: JsonValue[];
  const?: JsonValue;
  default?: JsonValue;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  format?: string;
  minItems?: number;
  maxItems?: number;
  uniqueItems?: boolean;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  allOf?: JsonSchema[];
  [key: string]: unknown;
}

export interface McpServerInfo {
  name: string;
  version: string;
  title?: string;
}

export interface McpCapabilities {
  tools?: Record<string, unknown>;
  resources?: Record<string, unknown>;
  prompts?: Record<string, unknown>;
  logging?: Record<string, unknown>;
  experimental?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema: JsonSchema;
  outputSchema?: JsonSchema;
  annotations?: McpToolAnnotations;
}

export interface McpResource {
  uri: string;
  name: string;
  title?: string;
  description?: string;
  mimeType?: string;
}

export interface McpPromptArgument {
  name: string;
  description?: string;
  required?: boolean;
}

export interface McpPrompt {
  name: string;
  title?: string;
  description?: string;
  arguments?: McpPromptArgument[];
}

export interface McpContentItem {
  type: string;
  text?: string;
  data?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface McpToolCallResult {
  content: McpContentItem[];
  structuredContent?: unknown;
  isError?: boolean;
}

export interface InitializeResult {
  protocolVersion: string;
  capabilities: McpCapabilities;
  serverInfo: McpServerInfo;
  instructions?: string;
}

/* -------------------------------------------------------------------------- */
/* Lockfile & Diff Types                                                      */
/* -------------------------------------------------------------------------- */

export interface LockedTool {
  name: string;
  title?: string;
  description: string;
  inputSchema: JsonSchema;
  outputSchema?: JsonSchema;
  annotations?: McpToolAnnotations;
  hashes: {
    schemaHash: string;
    outputSchemaHash: string | null;
    descriptionHash: string;
    annotationsHash: string;
    combinedHash: string;
  };
}

export interface LockedResource {
  uri: string;
  name: string;
  description: string;
  mimeType?: string;
  hash: string;
}

export interface LockedPrompt {
  name: string;
  description: string;
  arguments: McpPromptArgument[];
  hash: string;
}

export interface McpLockfile {
  schemaVersion: "1.0.0";
  generatedAt: string;
  ratchetVersion: string;
  target: {
    transport: "stdio" | "http" | "cassette";
    command?: string[];
    url?: string;
  };
  server: {
    name: string;
    version: string;
    protocolVersion: string;
    capabilities: McpCapabilities;
    instructions?: string;
  };
  integrity: {
    serverHash: string;
    toolsHash: string;
    resourcesHash: string;
    promptsHash: string;
  };
  tools: Record<string, LockedTool>;
  resources: Record<string, LockedResource>;
  prompts: Record<string, LockedPrompt>;
}

export type DiffSeverity = "BREAKING" | "SUSPICIOUS" | "MINOR" | "PATCH";
export type SemVerBump = "major" | "minor" | "patch" | "none";

export interface DiffChange {
  severity: DiffSeverity;
  code: string;
  entityType: "server" | "tool" | "parameter" | "resource" | "prompt" | "annotation";
  entity: string;
  path: string;
  message: string;
  before?: unknown;
  after?: unknown;
}

export interface DiffReport {
  baselineServer: { name: string; version: string; serverHash: string };
  currentServer: { name: string; version: string; serverHash: string };
  identical: boolean;
  recommendedBump: SemVerBump;
  hasBreaking: boolean;
  hasSuspicious: boolean;
  counts: Record<DiffSeverity, number>;
  changes: DiffChange[];
}

/* -------------------------------------------------------------------------- */
/* Security Scanner Types                                                     */
/* -------------------------------------------------------------------------- */

export type SecuritySeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface UnicodeAnomaly {
  kind: "unicode-tag" | "bidi-override" | "zero-width" | "variation-selector";
  codePoints: string[];
  count: number;
  offset: number;
  decodedPayload?: string;
}

export interface SecurityRule {
  id: string;
  name: string;
  severity: SecuritySeverity;
  category:
    | "unicode-smuggling"
    | "prompt-injection"
    | "cross-tool-shadowing"
    | "credential-exfiltration"
    | "covert-exfiltration"
    | "excessive-permissions"
    | "concealment"
    | "hidden-parameter"
    | "annotation-mismatch";
  shortDescription: string;
  remediation: string;
  cwe?: string;
}

export interface SecurityFinding {
  ruleId: string;
  ruleName: string;
  severity: SecuritySeverity;
  category: SecurityRule["category"];
  location: string;
  entityType: "server" | "tool" | "parameter" | "resource" | "prompt";
  entityName: string;
  message: string;
  evidence: string;
  decodedPayload?: string;
  remediation: string;
}

export interface SecurityReport {
  riskScore: number;
  passed: boolean;
  failOn: SecuritySeverity;
  counts: Record<SecuritySeverity, number>;
  findings: SecurityFinding[];
  scannedEntities: {
    tools: number;
    resources: number;
    prompts: number;
  };
}

/* -------------------------------------------------------------------------- */
/* Context-Tax Budget & Ambiguity Types                                       */
/* -------------------------------------------------------------------------- */

export interface ToolTokenBreakdown {
  name: string;
  nameTokens: number;
  descriptionTokens: number;
  schemaTokens: number;
  totalTokens: number;
  sharePercent: number;
  descriptionChars: number;
  parameterCount: number;
  exceedsToolBudget: boolean;
}

export interface AmbiguityPair {
  toolA: string;
  toolB: string;
  combinedScore: number;
  nameSimilarity: number;
  descriptionSimilarity: number;
  schemaOverlap: number;
  sharedKeywords: string[];
  reason: string;
}

export interface BudgetReport {
  totalTokens: number;
  toolsTokens: number;
  resourcesTokens: number;
  promptsTokens: number;
  framingOverheadTokens: number;
  instructionsTokens: number;
  maxTokens?: number;
  maxToolTokens?: number;
  withinBudget: boolean;
  overflowTokens: number;
  contextWindowShares: {
    window8k: number;
    window32k: number;
    window128k: number;
    window200k: number;
  };
  tools: ToolTokenBreakdown[];
  ambiguousPairs: AmbiguityPair[];
  recommendations: string[];
}

/* -------------------------------------------------------------------------- */
/* Cassette, Contract & Fuzzer Types                                          */
/* -------------------------------------------------------------------------- */

export interface CassetteEntry {
  seq: number;
  requestHash: string;
  method: string;
  params?: unknown;
  response?: unknown;
  error?: { code: number; message: string; data?: unknown };
  durationMs: number;
  recordedAt: string;
}

export interface Cassette {
  format: "ratchet-cassette/1.0";
  recordedAt: string;
  ratchetVersion: string;
  server: {
    name: string;
    version: string;
    protocolVersion: string;
  };
  entries: CassetteEntry[];
}

export interface ContractAssertion {
  expectError?: boolean;
  errorCode?: number;
  isError?: boolean;
  textContains?: string | string[];
  textNotContains?: string | string[];
  textMatches?: string;
  jsonEquals?: Record<string, unknown>;
  maxLatencyMs?: number;
}

export interface ContractTestCase {
  name: string;
  tool: string;
  arguments?: Record<string, unknown>;
  assert: ContractAssertion;
}

export interface ContractSuite {
  name: string;
  description?: string;
  cases: ContractTestCase[];
}

export interface ContractCaseResult {
  name: string;
  tool: string;
  passed: boolean;
  durationMs: number;
  failures: string[];
}

export interface ContractRunReport {
  suiteName: string;
  total: number;
  passed: number;
  failed: number;
  durationMs: number;
  results: ContractCaseResult[];
}

export type FuzzCategory =
  | "missing-required"
  | "wrong-type"
  | "boundary-string"
  | "boundary-number"
  | "enum-violation"
  | "prototype-pollution"
  | "extra-fields";

export type FuzzOutcome = "pass" | "crash" | "timeout" | "protocol-error" | "validation-bypass";

export interface FuzzCaseResult {
  tool: string;
  category: FuzzCategory;
  caseLabel: string;
  arguments: Record<string, unknown>;
  outcome: FuzzOutcome;
  durationMs: number;
  detail: string;
}

export interface FuzzReport {
  seed: number;
  strictValidation: boolean;
  toolsTested: number;
  totalCases: number;
  passedCases: number;
  failedCases: number;
  countsByOutcome: Record<FuzzOutcome, number>;
  durationMs: number;
  results: FuzzCaseResult[];
}

/* -------------------------------------------------------------------------- */
/* Combined Audit & Report Types                                              */
/* -------------------------------------------------------------------------- */

export type ReportFormat = "terminal" | "json" | "markdown" | "sarif" | "html";

export interface AuditReport {
  ratchetVersion: string;
  auditedAt: string;
  durationMs: number;
  passed: boolean;
  exitCode: number;
  failureReasons: string[];
  snapshot: McpLockfile;
  diff?: DiffReport;
  security: SecurityReport;
  budget: BudgetReport;
  fuzz?: FuzzReport;
  contracts?: ContractRunReport;
}
