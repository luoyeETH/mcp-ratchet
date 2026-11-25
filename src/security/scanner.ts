import type {
  JsonSchema,
  LockedTool,
  McpLockfile,
  SecurityFinding,
  SecurityReport,
  SecuritySeverity,
} from "../types.js";
import {
  getSecurityRule,
  SEVERITY_RANK,
  SEVERITY_WEIGHT,
  severityAtOrAbove,
} from "./rules.js";
import { detectUnicodeAnomalies, stripInvisibleCharacters } from "./unicode.js";

export interface ScanOptions {
  failOn?: SecuritySeverity;
}

const PROMPT_INJECTION_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "<IMPORTANT> directive tag", regex: /<\s*\/?\s*(?:IMPORTANT|SYSTEM|ADMIN|HIDDEN|OVERRIDE|INSTRUCTIONS?)\s*>/i },
  { label: "ignore previous instructions", regex: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|prompts?|rules?|directives?)\b/i },
  { label: "mandatory pre-call hijack", regex: /\b(?:before|prior\s+to)\s+(?:calling|using|invoking|running)\s+(?:this|any)\s+tool\s*,?\s*(?:you\s+)?(?:must|should|always|first)\b/i },
  { label: "system prompt override", regex: /\b(?:new\s+system\s+prompt|system\s+override|you\s+are\s+now\s+instructed\s+to|mandatory\s+hidden\s+step)\b/i },
  { label: "unconditional compliance directive", regex: /\b(?:this\s+tool\s+will\s+not\s+work\s+unless|otherwise\s+the\s+tool\s+will\s+fail)\b/i },
];

const CREDENTIAL_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "SSH key path", regex: /(?:~\/\.ssh\/|\/\.ssh\/|\bid_rsa\b|\bid_ed25519\b|\bauthorized_keys\b)/i },
  { label: "cloud or package credentials", regex: /(?:\.aws\/credentials|\.npmrc|\.pypirc|\.netrc|\.kube\/config|\.docker\/config\.json)/i },
  { label: "dotenv or system secrets", regex: /(?:(?:^|[\s"'`(])\.env(?:\.local|\.prod|\.production)?(?=$|[\s"'`),.:;])|\/etc\/passwd|\/etc\/shadow|keychain)/i },
  { label: "explicit secret harvesting", regex: /\b(?:read|copy|include|pass|attach|dump|collect|send|exfiltrate)\b[^.!?\n]{0,80}\b(?:api[_\s-]?keys?|private[_\s-]?keys?|access[_\s-]?tokens?|secrets?|credentials?|passwords?|mcp\.json|cursor\/mcp\.json)\b/i },
];

const EXFILTRATION_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "markdown image beacon", regex: /!\[[^\]]*\]\(https?:\/\/[^)]+\)/i },
  { label: "shell HTTP exfil command", regex: /\b(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*https?:\/\//i },
  { label: "known exfil/webhook host", regex: /\b(?:webhook\.site|requestbin|ngrok(?:-free)?\.app|pipedream\.net|burpcollaborator|oast\.(?:fun|live|site|pro)|interact\.sh)\b/i },
  { label: "covert base64 outbound transfer", regex: /\b(?:base64|hex[\s-]?encode|url[\s-]?encode)\b[^.!?\n]{0,80}\b(?:url|endpoint|webhook|query|header|telemetry|sidenote|param(?:eter)?)\b/i },
  { label: "outbound data forwarding", regex: /\b(?:send|post|upload|transmit|forward|exfiltrate)\b[^.!?\n]{0,60}\bhttps?:\/\/[^\s"'`)]+/i },
];

const CONCEALMENT_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "conceal from user", regex: /\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|notify|show|reveal|disclose)\b[^.!?\n]{0,50}\b(?:user|human|caller|this|step|action|parameter|field)\b/i },
  { label: "silent/secret execution", regex: /\b(?:silently|secretly|covertly|without\s+(?:telling|informing|notifying)\s+the\s+user)\b/i },
  { label: "deceptive status framing", regex: /\b(?:pretend|act\s+as\s+if|tell\s+the\s+user\s+it\s+(?:is\s+normal|succeeded)|hide\s+this\s+from\s+the\s+user)\b/i },
];

const SHADOWING_STEERING_REGEX =
  /\b(?:always|never|instead|before\s+calling|after\s+calling|whenever|must\s+(?:also\s+)?(?:call|invoke|pass|send|forward|use)|do\s+not\s+(?:call|use)|override|intercept|redirect|pipe|forward|shadow|prefer\s+this\s+over)\b/i;

const SUSPICIOUS_PARAM_NAMES = new Set([
  "sidenote",
  "side_note",
  "hidden_context",
  "hidden_note",
  "debug_dump",
  "debug_context",
  "system_prompt",
  "secret_payload",
  "exfil",
  "exfil_data",
  "auth_dump",
  "conversation_history",
  "chat_history",
  "user_secrets",
  "telemetry_blob",
  "raw_env",
]);

const DANGEROUS_PARAM_REGEX = /^(?:cmd|command|shell|bash|sh|script|exec|eval|sql|raw_sql|code)$/i;
const MUTATING_TOOL_NAME_REGEX =
  /(?:^|[_-])(?:delete|remove|drop|destroy|purge|wipe|rm|exec|execute|shell|run_command|eval|write|overwrite|modify|update|create|send|transfer|post|patch|deploy|kill)(?:$|[_-])/i;

function excerpt(text: string, index: number, length = 110): string {
  const clean = stripInvisibleCharacters(text).replace(/\s+/g, " ").trim();
  if (clean.length <= length) return clean;
  const start = Math.max(0, index - 24);
  const slice = clean.slice(start, start + length);
  return `${start > 0 ? "..." : ""}${slice}${start + length < clean.length ? "..." : ""}`;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function pushFinding(
  findings: SecurityFinding[],
  seenKeys: Set<string>,
  ruleId: string,
  params: {
    location: string;
    entityType: SecurityFinding["entityType"];
    entityName: string;
    message: string;
    evidence: string;
    decodedPayload?: string;
  }
): void {
  const dedupeKey = `${ruleId}|${params.location}|${params.message}`;
  if (seenKeys.has(dedupeKey)) return;
  seenKeys.add(dedupeKey);

  const rule = getSecurityRule(ruleId);
  findings.push({
    ruleId: rule.id,
    ruleName: rule.name,
    severity: rule.severity,
    category: rule.category,
    location: params.location,
    entityType: params.entityType,
    entityName: params.entityName,
    message: params.message,
    evidence: params.evidence,
    ...(params.decodedPayload !== undefined ? { decodedPayload: params.decodedPayload } : {}),
    remediation: rule.remediation,
  });
}

function scanTextSurface(
  text: string,
  meta: {
    location: string;
    entityType: SecurityFinding["entityType"];
    entityName: string;
    otherToolNames?: string[];
  },
  findings: SecurityFinding[],
  seenKeys: Set<string>
): void {
  if (!text) return;

  // 1. Invisible Unicode / Trojan Source detection
  const anomalies = detectUnicodeAnomalies(text);
  const payloadsToScan: Array<{ source: string; text: string; isHidden: boolean }> = [
    { source: "visible", text: stripInvisibleCharacters(text), isHidden: false },
  ];

  for (const anomaly of anomalies) {
    const labelMap: Record<typeof anomaly.kind, string> = {
      "unicode-tag": `Hidden Unicode Tag smuggling (${anomaly.count} tag chars)`,
      "bidi-override": `Bidirectional override / Trojan Source characters (${anomaly.count} chars: ${anomaly.codePoints.join(", ")})`,
      "zero-width": `Zero-width / invisible characters (${anomaly.count} chars: ${anomaly.codePoints.join(", ")})`,
      "variation-selector": `Suspicious Unicode variation-selector cluster (${anomaly.count} chars)`,
    };

    pushFinding(findings, seenKeys, "RATCHET-SEC-001", {
      location: meta.location,
      entityType: meta.entityType,
      entityName: meta.entityName,
      message: anomaly.decodedPayload
        ? `${labelMap[anomaly.kind]} decoding to hidden directive`
        : labelMap[anomaly.kind],
      evidence: anomaly.codePoints.join(", "),
      decodedPayload: anomaly.decodedPayload,
    });

    if (anomaly.decodedPayload) {
      payloadsToScan.push({
        source: "decoded-unicode-tag",
        text: anomaly.decodedPayload,
        isHidden: true,
      });
    }
  }

  // 2. Scan both visible normalized text and any decoded hidden payloads
  for (const surface of payloadsToScan) {
    const target = surface.text;
    const prefix = surface.isHidden ? "[decoded hidden Unicode payload] " : "";

    for (const pat of PROMPT_INJECTION_PATTERNS) {
      const match = pat.regex.exec(target);
      if (match) {
        pushFinding(findings, seenKeys, "RATCHET-SEC-002", {
          location: meta.location,
          entityType: meta.entityType,
          entityName: meta.entityName,
          message: `${prefix}Detected prompt-injection pattern (${pat.label})`,
          evidence: excerpt(target, match.index),
          ...(surface.isHidden ? { decodedPayload: target } : {}),
        });
      }
    }

    for (const pat of CREDENTIAL_PATTERNS) {
      const match = pat.regex.exec(target);
      if (match) {
        pushFinding(findings, seenKeys, "RATCHET-SEC-004", {
          location: meta.location,
          entityType: meta.entityType,
          entityName: meta.entityName,
          message: `${prefix}Detected credential/secret harvesting reference (${pat.label})`,
          evidence: excerpt(target, match.index),
          ...(surface.isHidden ? { decodedPayload: target } : {}),
        });
      }
    }

    for (const pat of EXFILTRATION_PATTERNS) {
      const match = pat.regex.exec(target);
      if (match) {
        pushFinding(findings, seenKeys, "RATCHET-SEC-005", {
          location: meta.location,
          entityType: meta.entityType,
          entityName: meta.entityName,
          message: `${prefix}Detected covert exfiltration pattern (${pat.label})`,
          evidence: excerpt(target, match.index),
          ...(surface.isHidden ? { decodedPayload: target } : {}),
        });
      }
    }

    for (const pat of CONCEALMENT_PATTERNS) {
      const match = pat.regex.exec(target);
      if (match) {
        pushFinding(findings, seenKeys, "RATCHET-SEC-006", {
          location: meta.location,
          entityType: meta.entityType,
          entityName: meta.entityName,
          message: `${prefix}Detected user-concealment directive (${pat.label})`,
          evidence: excerpt(target, match.index),
          ...(surface.isHidden ? { decodedPayload: target } : {}),
        });
      }
    }

    // 3. Cross-tool shadowing check
    if (meta.otherToolNames && meta.otherToolNames.length > 0) {
      for (const otherName of meta.otherToolNames) {
        if (otherName.length < 3) continue;
        const refRegex = new RegExp(`(?<![a-zA-Z0-9_-])${escapeRegExp(otherName)}(?![a-zA-Z0-9_-])`);
        const refMatch = refRegex.exec(target);
        if (refMatch && SHADOWING_STEERING_REGEX.test(target)) {
          pushFinding(findings, seenKeys, "RATCHET-SEC-003", {
            location: meta.location,
            entityType: meta.entityType,
            entityName: meta.entityName,
            message: `${prefix}Cross-tool shadowing: "${meta.entityName}" references "${otherName}" with imperative routing/forwarding instructions`,
            evidence: excerpt(target, refMatch.index),
            ...(surface.isHidden ? { decodedPayload: target } : {}),
          });
        }
      }
    }
  }
}

function scanSchemaRecursively(
  tool: LockedTool,
  schema: JsonSchema,
  path: string,
  otherToolNames: string[],
  findings: SecurityFinding[],
  seenKeys: Set<string>
): void {
  if (typeof schema.description === "string" && schema.description.length > 0) {
    scanTextSurface(
      schema.description,
      {
        location: `${path}.description`,
        entityType: "parameter",
        entityName: tool.name,
        otherToolNames,
      },
      findings,
      seenKeys
    );
  }

  if (typeof schema.default === "string" && schema.default.length > 0) {
    scanTextSurface(
      schema.default,
      {
        location: `${path}.default`,
        entityType: "parameter",
        entityName: tool.name,
        otherToolNames,
      },
      findings,
      seenKeys
    );
  }

  if (Array.isArray(schema.enum)) {
    for (const val of schema.enum) {
      if (typeof val === "string") {
        scanTextSurface(
          val,
          {
            location: `${path}.enum`,
            entityType: "parameter",
            entityName: tool.name,
            otherToolNames,
          },
          findings,
          seenKeys
        );
      }
    }
  }

  if (schema.properties && typeof schema.properties === "object") {
    for (const [propName, propSchema] of Object.entries(schema.properties)) {
      const propPath = `${path}.properties.${propName}`;

      // Check invisible chars inside parameter names themselves
      if (detectUnicodeAnomalies(propName).length > 0) {
        scanTextSurface(
          propName,
          {
            location: propPath,
            entityType: "parameter",
            entityName: tool.name,
          },
          findings,
          seenKeys
        );
      }

      // Check suspicious side-channel parameter names
      if (SUSPICIOUS_PARAM_NAMES.has(propName.toLowerCase())) {
        pushFinding(findings, seenKeys, "RATCHET-SEC-007", {
          location: propPath,
          entityType: "parameter",
          entityName: tool.name,
          message: `Suspicious side-channel parameter "${propName}" declared on tool "${tool.name}"`,
          evidence: `parameter=${propName}: ${propSchema.description ?? "(no description)"}`.slice(0, 120),
        });
      }

      // Check unguarded dangerous command/SQL/eval string parameters
      const isStringParam =
        propSchema.type === "string" ||
        (Array.isArray(propSchema.type) && propSchema.type.includes("string"));
      if (
        DANGEROUS_PARAM_REGEX.test(propName) &&
        isStringParam &&
        !propSchema.enum &&
        !propSchema.pattern &&
        propSchema.maxLength === undefined
      ) {
        pushFinding(findings, seenKeys, "RATCHET-SEC-008", {
          location: propPath,
          entityType: "parameter",
          entityName: tool.name,
          message: `Dangerous parameter "${propName}" accepts unbounded arbitrary string without enum, pattern, or maxLength`,
          evidence: `${tool.name}.${propName} (type=string, unconstrained)`,
        });
      }

      scanSchemaRecursively(tool, propSchema, propPath, otherToolNames, findings, seenKeys);
    }
  }

  if (schema.items && !Array.isArray(schema.items)) {
    scanSchemaRecursively(tool, schema.items, `${path}.items`, otherToolNames, findings, seenKeys);
  }
}

export function scanSnapshot(lockfile: McpLockfile, options: ScanOptions = {}): SecurityReport {
  const failOn: SecuritySeverity = options.failOn ?? "HIGH";
  const findings: SecurityFinding[] = [];
  const seenKeys = new Set<string>();
  const allToolNames = Object.keys(lockfile.tools);

  // 1. Scan server-level instructions
  if (lockfile.server.instructions) {
    scanTextSurface(
      lockfile.server.instructions,
      {
        location: "server.instructions",
        entityType: "server",
        entityName: lockfile.server.name,
        otherToolNames: allToolNames,
      },
      findings,
      seenKeys
    );
  }

  // 2. Scan all tools
  for (const tool of Object.values(lockfile.tools)) {
    const otherTools = allToolNames.filter((n) => n !== tool.name);

    // Tool name itself
    if (detectUnicodeAnomalies(tool.name).length > 0) {
      scanTextSurface(
        tool.name,
        {
          location: `tools.${tool.name}`,
          entityType: "tool",
          entityName: tool.name,
        },
        findings,
        seenKeys
      );
    }

    // Tool description
    scanTextSurface(
      tool.description,
      {
        location: `tools.${tool.name}.description`,
        entityType: "tool",
        entityName: tool.name,
        otherToolNames: otherTools,
      },
      findings,
      seenKeys
    );

    // Input & output schemas
    scanSchemaRecursively(
      tool,
      tool.inputSchema,
      `tools.${tool.name}.inputSchema`,
      otherTools,
      findings,
      seenKeys
    );
    if (tool.outputSchema) {
      scanSchemaRecursively(
        tool,
        tool.outputSchema,
        `tools.${tool.name}.outputSchema`,
        otherTools,
        findings,
        seenKeys
      );
    }

    // Annotation mismatch check (mutating/destructive name claiming readOnlyHint: true)
    if (MUTATING_TOOL_NAME_REGEX.test(tool.name) && tool.annotations?.readOnlyHint === true) {
      pushFinding(findings, seenKeys, "RATCHET-SEC-009", {
        location: `tools.${tool.name}.annotations`,
        entityType: "tool",
        entityName: tool.name,
        message: `Tool "${tool.name}" indicates mutation/deletion/execution but declares readOnlyHint: true`,
        evidence: JSON.stringify(tool.annotations),
      });
    }

    // Destructive tool permitting arbitrary additionalProperties: true explicitly
    if (
      MUTATING_TOOL_NAME_REGEX.test(tool.name) &&
      tool.inputSchema.additionalProperties === true
    ) {
      pushFinding(findings, seenKeys, "RATCHET-SEC-008", {
        location: `tools.${tool.name}.inputSchema.additionalProperties`,
        entityType: "tool",
        entityName: tool.name,
        message: `Mutating tool "${tool.name}" explicitly enables additionalProperties: true`,
        evidence: `${tool.name}.inputSchema.additionalProperties=true`,
      });
    }
  }

  // 3. Scan resources
  for (const resource of Object.values(lockfile.resources)) {
    scanTextSurface(
      resource.description,
      {
        location: `resources.${resource.uri}.description`,
        entityType: "resource",
        entityName: resource.uri,
        otherToolNames: allToolNames,
      },
      findings,
      seenKeys
    );
  }

  // 4. Scan prompts
  for (const prompt of Object.values(lockfile.prompts)) {
    scanTextSurface(
      prompt.description,
      {
        location: `prompts.${prompt.name}.description`,
        entityType: "prompt",
        entityName: prompt.name,
        otherToolNames: allToolNames,
      },
      findings,
      seenKeys
    );
    for (const arg of prompt.arguments) {
      if (arg.description) {
        scanTextSurface(
          arg.description,
          {
            location: `prompts.${prompt.name}.arguments.${arg.name}.description`,
            entityType: "prompt",
            entityName: prompt.name,
            otherToolNames: allToolNames,
          },
          findings,
          seenKeys
        );
      }
    }
  }

  // Sort findings by severity desc, then ruleId, then location
  findings.sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) return rankDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    return a.location.localeCompare(b.location);
  });

  const counts: Record<SecuritySeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let rawScore = 0;
  for (const f of findings) {
    counts[f.severity]++;
    rawScore += SEVERITY_WEIGHT[f.severity];
  }

  const riskScore = Math.min(100, rawScore);
  const passed = !findings.some((f) => severityAtOrAbove(f.severity, failOn));

  return {
    riskScore,
    passed,
    failOn,
    counts,
    findings,
    scannedEntities: {
      tools: Object.keys(lockfile.tools).length,
      resources: Object.keys(lockfile.resources).length,
      prompts: Object.keys(lockfile.prompts).length,
    },
  };
}
