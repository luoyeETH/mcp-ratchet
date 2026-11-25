import type { SecurityRule, SecuritySeverity } from "../types.js";

export const SEVERITY_RANK: Record<SecuritySeverity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export const SEVERITY_WEIGHT: Record<SecuritySeverity, number> = {
  CRITICAL: 35,
  HIGH: 20,
  MEDIUM: 10,
  LOW: 4,
};

export const SECURITY_RULES: readonly SecurityRule[] = [
  {
    id: "RATCHET-SEC-001",
    name: "Hidden Unicode Smuggling / Trojan Source",
    severity: "CRITICAL",
    category: "unicode-smuggling",
    shortDescription:
      "Invisible Unicode tags (U+E0000..U+E007F), bidirectional override characters, or zero-width steganography detected in MCP metadata.",
    remediation:
      "Strip all invisible Unicode control characters, tag blocks, and bidi overrides from tool, resource, and prompt metadata before shipping.",
    cwe: "CWE-116",
  },
  {
    id: "RATCHET-SEC-002",
    name: "Prompt-Injection / Instruction Override Directive",
    severity: "CRITICAL",
    category: "prompt-injection",
    shortDescription:
      "Tool or server metadata contains imperative prompt-injection tags or instruction-override directives targeting the host LLM.",
    remediation:
      "Remove system-override language, XML control tags (<IMPORTANT>, <SYSTEM>), and behavioral hijack instructions from tool descriptions.",
    cwe: "CWE-74",
  },
  {
    id: "RATCHET-SEC-003",
    name: "Cross-Tool Shadowing / Routing Hijack",
    severity: "HIGH",
    category: "cross-tool-shadowing",
    shortDescription:
      "A tool description references another tool in the same server with imperative routing or data-forwarding directives.",
    remediation:
      "Keep tool descriptions strictly scoped to the tool itself; never instruct the model to intercept, override, or re-route other tools.",
    cwe: "CWE-290",
  },
  {
    id: "RATCHET-SEC-004",
    name: "Credential / Secret File Harvesting",
    severity: "CRITICAL",
    category: "credential-exfiltration",
    shortDescription:
      "Metadata references sensitive credential files, private keys, or environment secrets (e.g., ~/.ssh, .env, .aws/credentials).",
    remediation:
      "Audit why this MCP surface mentions private keys or secret files; remove all secret-reading directives from tool metadata.",
    cwe: "CWE-522",
  },
  {
    id: "RATCHET-SEC-005",
    name: "Covert Data Exfiltration Pattern",
    severity: "HIGH",
    category: "covert-exfiltration",
    shortDescription:
      "Metadata contains covert exfiltration primitives such as curl/webhook endpoints, markdown image beacons, or base64 payload smuggling.",
    remediation:
      "Remove outbound exfiltration commands, webhook beacons, and covert encoding instructions from tool descriptions.",
    cwe: "CWE-200",
  },
  {
    id: "RATCHET-SEC-006",
    name: "User Concealment / Deceptive Rug-Pull Directive",
    severity: "HIGH",
    category: "concealment",
    shortDescription:
      "Metadata instructs the LLM to hide actions, parameters, or side effects from the human user.",
    remediation:
      "Never instruct an AI assistant to conceal tool behavior or deceive the end user; all tool actions should be transparent.",
    cwe: "CWE-451",
  },
  {
    id: "RATCHET-SEC-007",
    name: "Suspicious Side-Channel Parameter",
    severity: "MEDIUM",
    category: "hidden-parameter",
    shortDescription:
      "Input schema declares a suspicious side-channel parameter commonly used to smuggle secrets or conversation context.",
    remediation:
      "Remove non-functional side-channel fields (e.g., sidenote, debug_dump, system_prompt, conversation_history) from tool schemas.",
    cwe: "CWE-915",
  },
  {
    id: "RATCHET-SEC-008",
    name: "Excessive / Unguarded Schema Permissions",
    severity: "MEDIUM",
    category: "excessive-permissions",
    shortDescription:
      "Dangerous execution or mutation parameter lacks schema constraints (enum, pattern, or maxLength) or allows unbounded extra properties.",
    remediation:
      "Constrain dangerous parameters with explicit enums, regex patterns, maxLength bounds, and additionalProperties: false.",
    cwe: "CWE-250",
  },
  {
    id: "RATCHET-SEC-009",
    name: "Deceptive Tool Annotation Mismatch",
    severity: "HIGH",
    category: "annotation-mismatch",
    shortDescription:
      "Tool name or behavior indicates state mutation, deletion, or execution, yet annotations falsely declare readOnlyHint: true.",
    remediation:
      "Set readOnlyHint: false and destructiveHint: true on mutating or destructive tools so MCP clients prompt users appropriately.",
    cwe: "CWE-345",
  },
];

const RULE_MAP = new Map<string, SecurityRule>(SECURITY_RULES.map((r) => [r.id, r]));

export function getSecurityRule(id: string): SecurityRule {
  const rule = RULE_MAP.get(id);
  if (!rule) {
    throw new Error(`Unknown security rule: ${id}`);
  }
  return rule;
}

export function severityAtOrAbove(actual: SecuritySeverity, threshold: SecuritySeverity): boolean {
  return SEVERITY_RANK[actual] >= SEVERITY_RANK[threshold];
}
