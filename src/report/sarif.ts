import type {
  AuditReport,
  DiffReport,
  SecurityReport,
  SecuritySeverity,
} from "../types.js";
import { sha256Text } from "../lockfile/canonical.js";
import { SECURITY_RULES } from "../security/rules.js";
import { RATCHET_VERSION } from "../version.js";

export interface SarifOptions {
  artifactUri?: string;
}

function toSarifLevel(severity: SecuritySeverity): "error" | "warning" | "note" {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    case "LOW":
      return "note";
  }
}

function toSecurityScore(severity: SecuritySeverity): string {
  switch (severity) {
    case "CRITICAL":
      return "9.5";
    case "HIGH":
      return "7.8";
    case "MEDIUM":
      return "5.3";
    case "LOW":
      return "2.5";
  }
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string; markdown: string };
          defaultConfiguration: { level: "error" | "warning" | "note" };
          properties: {
            tags: string[];
            precision: "high" | "medium";
            "security-severity": string;
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number; startColumn: number };
        };
        logicalLocations: Array<{
          name: string;
          fullyQualifiedName: string;
          kind: string;
        }>;
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
      properties?: Record<string, unknown>;
    }>;
  }>;
}

/**
 * Generates an OASIS SARIF 2.1.0 document compatible with GitHub Code Scanning.
 */
export function buildSarifLog(
  input: Pick<AuditReport, "security"> & { diff?: DiffReport },
  options: SarifOptions = {}
): SarifLog {
  const artifactUri = options.artifactUri ?? "mcp-lock.json";

  const rules = SECURITY_RULES.map((rule) => ({
    id: rule.id,
    name: rule.name.replace(/[^A-Za-z0-9]/g, ""),
    shortDescription: { text: rule.name },
    fullDescription: { text: rule.shortDescription },
    help: {
      text: `${rule.shortDescription}\n\nRemediation: ${rule.remediation}`,
      markdown: `**${rule.name}** (${rule.severity})\n\n${rule.shortDescription}\n\n**Remediation:** ${rule.remediation}`,
    },
    defaultConfiguration: { level: toSarifLevel(rule.severity) },
    properties: {
      tags: ["security", "mcp", "ai-agent", rule.category, ...(rule.cwe ? [rule.cwe] : [])],
      precision: "high" as const,
      "security-severity": toSecurityScore(rule.severity),
    },
  }));

  // Add synthetic rules for lockfile breaking drift and rug-pull description diffs.
  rules.push(
    {
      id: "RATCHET-DIFF-BREAKING",
      name: "McpBreakingContractDrift",
      shortDescription: { text: "Breaking MCP schema drift against lockfile" },
      fullDescription: {
        text: "The MCP server introduced a backwards-incompatible tool, parameter, resource, or prompt contract change.",
      },
      help: {
        text: "Review breaking MCP contract changes and bump the server major version or update mcp-lock.json intentionally.",
        markdown:
          "**Breaking MCP Contract Drift**\n\nReview the schema change and either restore compatibility or explicitly regenerate `mcp-lock.json`.",
      },
      defaultConfiguration: { level: "error" },
      properties: {
        tags: ["reliability", "mcp", "contract-drift"],
        precision: "high",
        "security-severity": "7.0",
      },
    },
    {
      id: "RATCHET-DIFF-SUSPICIOUS",
      name: "McpSuspiciousRugPullDrift",
      shortDescription: { text: "Suspicious silent MCP description or privilege mutation" },
      fullDescription: {
        text: "A tool, parameter, resource, or prompt description or privilege annotation changed without a corresponding structural schema update.",
      },
      help: {
        text: "Inspect mutated MCP prose for prompt-poisoning or rug-pull behavior before approving the lockfile update.",
        markdown:
          "**Suspicious MCP Rug-Pull Mutation**\n\nVerify every changed word in tool descriptions before updating `mcp-lock.json`.",
      },
      defaultConfiguration: { level: "error" },
      properties: {
        tags: ["security", "mcp", "rug-pull"],
        precision: "high",
        "security-severity": "8.5",
      },
    }
  );

  const results: SarifLog["runs"][0]["results"] = [];

  for (const finding of input.security.findings) {
    const fingerprint = sha256Text(
      `${finding.ruleId}:${finding.location}:${finding.message}`
    ).replace("sha256:", "");
    const messageText = finding.decodedPayload
      ? `${finding.message} | Decoded hidden payload: ${finding.decodedPayload}`
      : `${finding.message} | Evidence: ${finding.evidence}`;

    results.push({
      ruleId: finding.ruleId,
      level: toSarifLevel(finding.severity),
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1, startColumn: 1 },
          },
          logicalLocations: [
            {
              name: finding.entityName,
              fullyQualifiedName: finding.location,
              kind: finding.entityType,
            },
          ],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint.slice(0, 32),
      },
      properties: {
        severity: finding.severity,
        category: finding.category,
        ...(finding.decodedPayload ? { decodedPayload: finding.decodedPayload } : {}),
      },
    });
  }

  if (input.diff) {
    for (const change of input.diff.changes) {
      if (change.severity !== "BREAKING" && change.severity !== "SUSPICIOUS") continue;
      const ruleId =
        change.severity === "BREAKING" ? "RATCHET-DIFF-BREAKING" : "RATCHET-DIFF-SUSPICIOUS";
      const fingerprint = sha256Text(`${ruleId}:${change.code}:${change.path}`).replace(
        "sha256:",
        ""
      );

      results.push({
        ruleId,
        level: "error",
        message: { text: `[${change.code}] ${change.message}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: artifactUri },
              region: { startLine: 1, startColumn: 1 },
            },
            logicalLocations: [
              {
                name: change.entity,
                fullyQualifiedName: change.path,
                kind: change.entityType,
              },
            ],
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: fingerprint.slice(0, 32),
        },
        properties: {
          diffSeverity: change.severity,
          diffCode: change.code,
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-ratchet",
            version: RATCHET_VERSION,
            informationUri: "https://github.com/luoyeETH/mcp-ratchet",
            rules,
          },
        },
        results,
      },
    ],
  };
}

export function formatSarifJson(
  input: { security: SecurityReport; diff?: DiffReport },
  options: SarifOptions = {}
): string {
  return `${JSON.stringify(buildSarifLog(input, options), null, 2)}\n`;
}
