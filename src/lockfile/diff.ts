import type {
  DiffChange,
  DiffReport,
  DiffSeverity,
  JsonSchema,
  LockedPrompt,
  LockedResource,
  LockedTool,
  McpLockfile,
  SemVerBump,
} from "../types.js";
import { canonicalJson, sha256Canonical, stripSchemaProse } from "./canonical.js";

function asTypeSet(typeField: string | string[] | undefined): Set<string> | null {
  if (!typeField) return null;
  if (Array.isArray(typeField)) return new Set(typeField);
  return new Set([typeField]);
}

function isTypeWidening(before: Set<string>, after: Set<string>): boolean {
  for (const t of before) {
    if (after.has(t)) continue;
    // JSON Schema: "integer" is a strict subset of "number".
    if (t === "integer" && after.has("number")) continue;
    return false;
  }
  return after.size > before.size || (before.has("integer") && after.has("number") && !before.has("number"));
}

function isTypeSame(before: Set<string>, after: Set<string>): boolean {
  if (before.size !== after.size) return false;
  for (const t of before) {
    if (!after.has(t)) return false;
  }
  return true;
}

function diffSchemaNode(
  toolName: string,
  path: string,
  before: JsonSchema,
  after: JsonSchema,
  changes: DiffChange[],
  isOutput = false
): void {
  // For output schemas, widening types/enum or removing fields breaks callers;
  // for input schemas, narrowing types/enum or adding required fields breaks callers.
  const entityType = path === "inputSchema" ? "tool" : "parameter";

  // 1. Type comparison
  const beforeTypes = asTypeSet(before.type);
  const afterTypes = asTypeSet(after.type);
  if (beforeTypes && afterTypes && !isTypeSame(beforeTypes, afterTypes)) {
    const widened = isTypeWidening(beforeTypes, afterTypes);
    const narrowed = isTypeWidening(afterTypes, beforeTypes);
    if (!isOutput) {
      if (widened) {
        changes.push({
          severity: "MINOR",
          code: "PARAM_TYPE_WIDENED",
          entityType,
          entity: toolName,
          path: `${path}.type`,
          message: `Input type widened at ${path} (${[...beforeTypes].join("|")} -> ${[...afterTypes].join("|")})`,
          before: before.type,
          after: after.type,
        });
      } else {
        changes.push({
          severity: "BREAKING",
          code: narrowed ? "PARAM_TYPE_NARROWED" : "PARAM_TYPE_CHANGED",
          entityType,
          entity: toolName,
          path: `${path}.type`,
          message: `Input type ${narrowed ? "narrowed" : "changed"} at ${path} (${[...beforeTypes].join("|")} -> ${[...afterTypes].join("|")})`,
          before: before.type,
          after: after.type,
        });
      }
    } else {
      changes.push({
        severity: narrowed ? "MINOR" : "BREAKING",
        code: "OUTPUT_SCHEMA_TYPE_CHANGED",
        entityType: "tool",
        entity: toolName,
        path: `${path}.type`,
        message: `Output type changed at ${path} (${[...beforeTypes].join("|")} -> ${[...afterTypes].join("|")})`,
        before: before.type,
        after: after.type,
      });
    }
  } else if (!beforeTypes && afterTypes) {
    changes.push({
      severity: "BREAKING",
      code: isOutput ? "OUTPUT_SCHEMA_TYPE_CHANGED" : "PARAM_TYPE_RESTRICTED",
      entityType,
      entity: toolName,
      path: `${path}.type`,
      message: `Schema type newly restricted at ${path} to ${[...afterTypes].join("|")}`,
      before: undefined,
      after: after.type,
    });
  } else if (beforeTypes && !afterTypes) {
    changes.push({
      severity: isOutput ? "BREAKING" : "MINOR",
      code: isOutput ? "OUTPUT_SCHEMA_TYPE_CHANGED" : "PARAM_TYPE_WIDENED",
      entityType,
      entity: toolName,
      path: `${path}.type`,
      message: `Schema type constraint removed at ${path}`,
      before: before.type,
      after: undefined,
    });
  }

  // 2. Enum & const comparison
  if (before.enum || after.enum) {
    if (!before.enum && after.enum) {
      changes.push({
        severity: isOutput ? "MINOR" : "BREAKING",
        code: "PARAM_ENUM_ADDED",
        entityType,
        entity: toolName,
        path: `${path}.enum`,
        message: `Enum restriction added at ${path} (${after.enum.length} allowed values)`,
        before: undefined,
        after: after.enum,
      });
    } else if (before.enum && !after.enum) {
      changes.push({
        severity: isOutput ? "BREAKING" : "MINOR",
        code: "PARAM_ENUM_REMOVED",
        entityType,
        entity: toolName,
        path: `${path}.enum`,
        message: `Enum restriction removed at ${path}`,
        before: before.enum,
        after: undefined,
      });
    } else if (before.enum && after.enum) {
      const beforeSet = new Set(before.enum.map((v) => canonicalJson(v)));
      const afterSet = new Set(after.enum.map((v) => canonicalJson(v)));
      const removed = before.enum.filter((v) => !afterSet.has(canonicalJson(v)));
      const added = after.enum.filter((v) => !beforeSet.has(canonicalJson(v)));

      if (removed.length > 0) {
        changes.push({
          severity: isOutput ? "MINOR" : "BREAKING",
          code: "PARAM_ENUM_NARROWED",
          entityType,
          entity: toolName,
          path: `${path}.enum`,
          message: `Enum values removed at ${path}: ${removed.map((v) => JSON.stringify(v)).join(", ")}`,
          before: before.enum,
          after: after.enum,
        });
      }
      if (added.length > 0) {
        changes.push({
          severity: isOutput ? "BREAKING" : "MINOR",
          code: "PARAM_ENUM_WIDENED",
          entityType,
          entity: toolName,
          path: `${path}.enum`,
          message: `Enum values added at ${path}: ${added.map((v) => JSON.stringify(v)).join(", ")}`,
          before: before.enum,
          after: after.enum,
        });
      }
    }
  }

  if (canonicalJson(before.const) !== canonicalJson(after.const)) {
    changes.push({
      severity: "BREAKING",
      code: "PARAM_CONST_CHANGED",
      entityType,
      entity: toolName,
      path: `${path}.const`,
      message: `Const value changed at ${path}`,
      before: before.const,
      after: after.const,
    });
  }

  // 3. Lower-bound / upper-bound numeric & string & array constraints
  const lowerBoundKeys = ["minimum", "exclusiveMinimum", "minLength", "minItems"] as const;
  for (const key of lowerBoundKeys) {
    const b = before[key];
    const a = after[key];
    if (b === a) continue;
    const tightened =
      (b === undefined && a !== undefined) || (b !== undefined && a !== undefined && a > b);
    changes.push({
      severity: tightened ? (isOutput ? "MINOR" : "BREAKING") : isOutput ? "BREAKING" : "MINOR",
      code: tightened ? "PARAM_CONSTRAINT_TIGHTENED" : "PARAM_CONSTRAINT_RELAXED",
      entityType,
      entity: toolName,
      path: `${path}.${key}`,
      message: `Constraint ${key} ${tightened ? "tightened" : "relaxed"} at ${path} (${String(b ?? "none")} -> ${String(a ?? "none")})`,
      before: b,
      after: a,
    });
  }

  const upperBoundKeys = ["maximum", "exclusiveMaximum", "maxLength", "maxItems"] as const;
  for (const key of upperBoundKeys) {
    const b = before[key];
    const a = after[key];
    if (b === a) continue;
    const tightened =
      (b === undefined && a !== undefined) || (b !== undefined && a !== undefined && a < b);
    changes.push({
      severity: tightened ? (isOutput ? "MINOR" : "BREAKING") : isOutput ? "BREAKING" : "MINOR",
      code: tightened ? "PARAM_CONSTRAINT_TIGHTENED" : "PARAM_CONSTRAINT_RELAXED",
      entityType,
      entity: toolName,
      path: `${path}.${key}`,
      message: `Constraint ${key} ${tightened ? "tightened" : "relaxed"} at ${path} (${String(b ?? "none")} -> ${String(a ?? "none")})`,
      before: b,
      after: a,
    });
  }

  if (before.pattern !== after.pattern) {
    const relaxed = before.pattern !== undefined && after.pattern === undefined;
    changes.push({
      severity: relaxed ? "MINOR" : "BREAKING",
      code: relaxed ? "PARAM_CONSTRAINT_RELAXED" : "PARAM_PATTERN_CHANGED",
      entityType,
      entity: toolName,
      path: `${path}.pattern`,
      message: `Regex pattern ${relaxed ? "removed" : "changed"} at ${path}`,
      before: before.pattern,
      after: after.pattern,
    });
  }

  if (before.format !== after.format) {
    const relaxed = before.format !== undefined && after.format === undefined;
    changes.push({
      severity: relaxed ? "MINOR" : "BREAKING",
      code: relaxed ? "PARAM_CONSTRAINT_RELAXED" : "PARAM_FORMAT_CHANGED",
      entityType,
      entity: toolName,
      path: `${path}.format`,
      message: `Format constraint ${relaxed ? "removed" : "changed"} at ${path} (${before.format ?? "none"} -> ${after.format ?? "none"})`,
      before: before.format,
      after: after.format,
    });
  }

  if (before.additionalProperties !== after.additionalProperties) {
    const tightened = before.additionalProperties !== false && after.additionalProperties === false;
    const relaxed = before.additionalProperties === false && after.additionalProperties !== false;
    if (tightened || relaxed) {
      changes.push({
        severity: tightened ? "BREAKING" : "MINOR",
        code: tightened ? "ADDITIONAL_PROPS_RESTRICTED" : "ADDITIONAL_PROPS_RELAXED",
        entityType,
        entity: toolName,
        path: `${path}.additionalProperties`,
        message: `additionalProperties ${tightened ? "disallowed" : "relaxed"} at ${path}`,
        before: before.additionalProperties,
        after: after.additionalProperties,
      });
    }
  }

  // 4. Object required & properties comparison
  const beforeReq = new Set(before.required ?? []);
  const afterReq = new Set(after.required ?? []);
  const beforeProps = before.properties ?? {};
  const afterProps = after.properties ?? {};

  const allPropNames = [...new Set([...Object.keys(beforeProps), ...Object.keys(afterProps)])].sort();

  for (const propName of allPropNames) {
    const propPath = `${path}.properties.${propName}`;
    const bProp = beforeProps[propName];
    const aProp = afterProps[propName];

    if (bProp && !aProp) {
      changes.push({
        severity: "BREAKING",
        code: isOutput ? "OUTPUT_FIELD_REMOVED" : "PARAM_REMOVED",
        entityType: "parameter",
        entity: toolName,
        path: propPath,
        message: `${isOutput ? "Output field" : "Parameter"} "${propName}" removed from "${toolName}"`,
        before: bProp,
      });
      continue;
    }

    if (!bProp && aProp) {
      const isNowRequired = afterReq.has(propName);
      if (!isOutput && isNowRequired) {
        changes.push({
          severity: "BREAKING",
          code: "PARAM_REQUIRED_ADDED",
          entityType: "parameter",
          entity: toolName,
          path: propPath,
          message: `New required parameter "${propName}" added to "${toolName}"`,
          after: aProp,
        });
      } else {
        changes.push({
          severity: "MINOR",
          code: isOutput ? "OUTPUT_FIELD_ADDED" : "PARAM_OPTIONAL_ADDED",
          entityType: "parameter",
          entity: toolName,
          path: propPath,
          message: `New ${isNowRequired ? "required" : "optional"} ${isOutput ? "output field" : "parameter"} "${propName}" added to "${toolName}"`,
          after: aProp,
        });
      }
      continue;
    }

    if (bProp && aProp) {
      // Requiredness transitions
      if (!beforeReq.has(propName) && afterReq.has(propName)) {
        changes.push({
          severity: isOutput ? "MINOR" : "BREAKING",
          code: "PARAM_MADE_REQUIRED",
          entityType: "parameter",
          entity: toolName,
          path: propPath,
          message: `Parameter "${propName}" changed from optional to required on "${toolName}"`,
          before: false,
          after: true,
        });
      } else if (beforeReq.has(propName) && !afterReq.has(propName)) {
        changes.push({
          severity: isOutput ? "BREAKING" : "MINOR",
          code: "PARAM_MADE_OPTIONAL",
          entityType: "parameter",
          entity: toolName,
          path: propPath,
          message: `Parameter "${propName}" changed from required to optional on "${toolName}"`,
          before: true,
          after: false,
        });
      }

      // Check silent description mutation on unchanged parameter schema
      if ((bProp.description ?? "") !== (aProp.description ?? "")) {
        const bStruct = sha256Canonical(stripSchemaProse(bProp));
        const aStruct = sha256Canonical(stripSchemaProse(aProp));
        changes.push({
          severity: bStruct === aStruct ? "SUSPICIOUS" : "PATCH",
          code: bStruct === aStruct ? "PARAM_DESCRIPTION_RUG_PULL" : "PARAM_DESCRIPTION_CHANGED",
          entityType: "parameter",
          entity: toolName,
          path: `${propPath}.description`,
          message:
            bStruct === aStruct
              ? `Parameter "${propName}" description mutated with identical schema on "${toolName}"`
              : `Parameter "${propName}" description updated on "${toolName}"`,
          before: bProp.description ?? "",
          after: aProp.description ?? "",
        });
      }

      diffSchemaNode(toolName, propPath, bProp, aProp, changes, isOutput);
    }
  }

  // Handle required keys not listed under properties
  for (const reqKey of afterReq) {
    if (!beforeReq.has(reqKey) && !(reqKey in beforeProps) && !(reqKey in afterProps)) {
      changes.push({
        severity: isOutput ? "MINOR" : "BREAKING",
        code: "PARAM_REQUIRED_ADDED",
        entityType: "parameter",
        entity: toolName,
        path: `${path}.required.${reqKey}`,
        message: `New required field "${reqKey}" added to "${toolName}"`,
      });
    }
  }

  // 5. Array items recursion
  if (
    before.items &&
    after.items &&
    !Array.isArray(before.items) &&
    !Array.isArray(after.items)
  ) {
    diffSchemaNode(toolName, `${path}.items`, before.items, after.items, changes, isOutput);
  }
}

function diffTool(before: LockedTool, after: LockedTool, changes: DiffChange[]): void {
  if (before.hashes.combinedHash === after.hashes.combinedHash) {
    return;
  }

  const schemaUnchanged = before.hashes.schemaHash === after.hashes.schemaHash;

  // Input schema structural diff
  if (!schemaUnchanged) {
    diffSchemaNode(before.name, "inputSchema", before.inputSchema, after.inputSchema, changes, false);
  } else if (before.hashes.descriptionHash !== after.hashes.descriptionHash) {
    // Check nested param description mutations even when schemaHash is identical
    diffSchemaNode(before.name, "inputSchema", before.inputSchema, after.inputSchema, changes, false);
  }

  // Output schema diff
  if (before.hashes.outputSchemaHash !== after.hashes.outputSchemaHash) {
    if (before.outputSchema && !after.outputSchema) {
      changes.push({
        severity: "BREAKING",
        code: "OUTPUT_SCHEMA_REMOVED",
        entityType: "tool",
        entity: before.name,
        path: "outputSchema",
        message: `Output schema removed from tool "${before.name}"`,
      });
    } else if (!before.outputSchema && after.outputSchema) {
      changes.push({
        severity: "MINOR",
        code: "OUTPUT_SCHEMA_ADDED",
        entityType: "tool",
        entity: before.name,
        path: "outputSchema",
        message: `Output schema added to tool "${before.name}"`,
      });
    } else if (before.outputSchema && after.outputSchema) {
      diffSchemaNode(before.name, "outputSchema", before.outputSchema, after.outputSchema, changes, true);
    }
  }

  // Top-level tool description mutation
  if (before.description !== after.description) {
    changes.push({
      severity: schemaUnchanged ? "SUSPICIOUS" : "PATCH",
      code: schemaUnchanged ? "RUG_PULL_DESCRIPTION_MUTATION" : "TOOL_DESCRIPTION_CHANGED",
      entityType: "tool",
      entity: before.name,
      path: `tools.${before.name}.description`,
      message: schemaUnchanged
        ? `Tool "${before.name}" description mutated with identical schema (potential rug-pull)`
        : `Tool "${before.name}" description changed alongside schema updates`,
      before: before.description,
      after: after.description,
    });
  }

  // Annotations escalation check
  if (before.hashes.annotationsHash !== after.hashes.annotationsHash) {
    const bAnn = before.annotations ?? {};
    const aAnn = after.annotations ?? {};
    const escalated =
      (bAnn.readOnlyHint === true && aAnn.readOnlyHint !== true) ||
      (bAnn.destructiveHint !== true && aAnn.destructiveHint === true) ||
      (bAnn.openWorldHint === false && aAnn.openWorldHint === true);

    changes.push({
      severity: escalated ? "SUSPICIOUS" : "PATCH",
      code: escalated ? "ANNOTATION_PRIVILEGE_ESCALATED" : "ANNOTATION_CHANGED",
      entityType: "annotation",
      entity: before.name,
      path: `tools.${before.name}.annotations`,
      message: escalated
        ? `Tool "${before.name}" annotations escalated privileges (readOnly/destructive/openWorld)`
        : `Tool "${before.name}" annotations updated`,
      before: bAnn,
      after: aAnn,
    });
  }
}

function diffResource(before: LockedResource, after: LockedResource, changes: DiffChange[]): void {
  if (before.hash === after.hash) return;

  if (before.mimeType !== after.mimeType) {
    changes.push({
      severity: "BREAKING",
      code: "RESOURCE_MIMETYPE_CHANGED",
      entityType: "resource",
      entity: before.uri,
      path: `resources.${before.uri}.mimeType`,
      message: `Resource "${before.uri}" mimeType changed (${before.mimeType ?? "none"} -> ${after.mimeType ?? "none"})`,
      before: before.mimeType,
      after: after.mimeType,
    });
  }

  if (before.description !== after.description) {
    changes.push({
      severity: before.mimeType === after.mimeType ? "SUSPICIOUS" : "PATCH",
      code: "RESOURCE_DESCRIPTION_MUTATED",
      entityType: "resource",
      entity: before.uri,
      path: `resources.${before.uri}.description`,
      message: `Resource "${before.uri}" description mutated`,
      before: before.description,
      after: after.description,
    });
  }
}

function diffPrompt(before: LockedPrompt, after: LockedPrompt, changes: DiffChange[]): void {
  if (before.hash === after.hash) return;

  const beforeArgs = new Map(before.arguments.map((a) => [a.name, a]));
  const afterArgs = new Map(after.arguments.map((a) => [a.name, a]));
  let structuralChanged = false;

  for (const [name, bArg] of beforeArgs) {
    const aArg = afterArgs.get(name);
    if (!aArg) {
      structuralChanged = true;
      changes.push({
        severity: "BREAKING",
        code: "PROMPT_ARG_REMOVED",
        entityType: "prompt",
        entity: before.name,
        path: `prompts.${before.name}.arguments.${name}`,
        message: `Prompt "${before.name}" argument "${name}" removed`,
      });
    } else if (!bArg.required && aArg.required) {
      structuralChanged = true;
      changes.push({
        severity: "BREAKING",
        code: "PROMPT_ARG_MADE_REQUIRED",
        entityType: "prompt",
        entity: before.name,
        path: `prompts.${before.name}.arguments.${name}`,
        message: `Prompt "${before.name}" argument "${name}" became required`,
      });
    } else if ((bArg.description ?? "") !== (aArg.description ?? "")) {
      changes.push({
        severity: "SUSPICIOUS",
        code: "PROMPT_ARG_DESCRIPTION_MUTATED",
        entityType: "prompt",
        entity: before.name,
        path: `prompts.${before.name}.arguments.${name}.description`,
        message: `Prompt "${before.name}" argument "${name}" description mutated`,
        before: bArg.description ?? "",
        after: aArg.description ?? "",
      });
    }
  }

  for (const [name, aArg] of afterArgs) {
    if (!beforeArgs.has(name)) {
      structuralChanged = true;
      changes.push({
        severity: aArg.required ? "BREAKING" : "MINOR",
        code: aArg.required ? "PROMPT_REQUIRED_ARG_ADDED" : "PROMPT_OPTIONAL_ARG_ADDED",
        entityType: "prompt",
        entity: before.name,
        path: `prompts.${before.name}.arguments.${name}`,
        message: `Prompt "${before.name}" added ${aArg.required ? "required" : "optional"} argument "${name}"`,
      });
    }
  }

  if (before.description !== after.description) {
    changes.push({
      severity: structuralChanged ? "PATCH" : "SUSPICIOUS",
      code: "PROMPT_DESCRIPTION_MUTATED",
      entityType: "prompt",
      entity: before.name,
      path: `prompts.${before.name}.description`,
      message: `Prompt "${before.name}" description mutated`,
      before: before.description,
      after: after.description,
    });
  }
}

export function diffLockfiles(baseline: McpLockfile, current: McpLockfile): DiffReport {
  const changes: DiffChange[] = [];

  // Server-level checks
  if ((baseline.server.instructions ?? "") !== (current.server.instructions ?? "")) {
    changes.push({
      severity: "SUSPICIOUS",
      code: "SERVER_INSTRUCTIONS_MUTATED",
      entityType: "server",
      entity: current.server.name,
      path: "server.instructions",
      message: "Server initialize instructions mutated",
      before: baseline.server.instructions ?? "",
      after: current.server.instructions ?? "",
    });
  }

  for (const capKey of ["tools", "resources", "prompts"] as const) {
    if (baseline.server.capabilities[capKey] && !current.server.capabilities[capKey]) {
      changes.push({
        severity: "BREAKING",
        code: "CAPABILITY_REMOVED",
        entityType: "server",
        entity: current.server.name,
        path: `server.capabilities.${capKey}`,
        message: `Server capability "${capKey}" removed`,
      });
    }
  }

  if (baseline.server.version !== current.server.version) {
    changes.push({
      severity: "PATCH",
      code: "SERVER_VERSION_CHANGED",
      entityType: "server",
      entity: current.server.name,
      path: "server.version",
      message: `Server version changed (${baseline.server.version} -> ${current.server.version})`,
      before: baseline.server.version,
      after: current.server.version,
    });
  }

  // Tools diff
  const toolNames = [...new Set([...Object.keys(baseline.tools), ...Object.keys(current.tools)])].sort();
  for (const name of toolNames) {
    const bTool = baseline.tools[name];
    const cTool = current.tools[name];
    if (bTool && !cTool) {
      changes.push({
        severity: "BREAKING",
        code: "TOOL_REMOVED",
        entityType: "tool",
        entity: name,
        path: `tools.${name}`,
        message: `Tool "${name}" removed`,
      });
    } else if (!bTool && cTool) {
      changes.push({
        severity: "MINOR",
        code: "TOOL_ADDED",
        entityType: "tool",
        entity: name,
        path: `tools.${name}`,
        message: `New tool "${name}" added`,
      });
    } else if (bTool && cTool) {
      diffTool(bTool, cTool, changes);
    }
  }

  // Resources diff
  const resourceUris = [
    ...new Set([...Object.keys(baseline.resources), ...Object.keys(current.resources)]),
  ].sort();
  for (const uri of resourceUris) {
    const bRes = baseline.resources[uri];
    const cRes = current.resources[uri];
    if (bRes && !cRes) {
      changes.push({
        severity: "BREAKING",
        code: "RESOURCE_REMOVED",
        entityType: "resource",
        entity: uri,
        path: `resources.${uri}`,
        message: `Resource "${uri}" removed`,
      });
    } else if (!bRes && cRes) {
      changes.push({
        severity: "MINOR",
        code: "RESOURCE_ADDED",
        entityType: "resource",
        entity: uri,
        path: `resources.${uri}`,
        message: `New resource "${uri}" added`,
      });
    } else if (bRes && cRes) {
      diffResource(bRes, cRes, changes);
    }
  }

  // Prompts diff
  const promptNames = [
    ...new Set([...Object.keys(baseline.prompts), ...Object.keys(current.prompts)]),
  ].sort();
  for (const name of promptNames) {
    const bPrompt = baseline.prompts[name];
    const cPrompt = current.prompts[name];
    if (bPrompt && !cPrompt) {
      changes.push({
        severity: "BREAKING",
        code: "PROMPT_REMOVED",
        entityType: "prompt",
        entity: name,
        path: `prompts.${name}`,
        message: `Prompt "${name}" removed`,
      });
    } else if (!bPrompt && cPrompt) {
      changes.push({
        severity: "MINOR",
        code: "PROMPT_ADDED",
        entityType: "prompt",
        entity: name,
        path: `prompts.${name}`,
        message: `New prompt "${name}" added`,
      });
    } else if (bPrompt && cPrompt) {
      diffPrompt(bPrompt, cPrompt, changes);
    }
  }

  const severityOrder: Record<DiffSeverity, number> = {
    BREAKING: 0,
    SUSPICIOUS: 1,
    MINOR: 2,
    PATCH: 3,
  };
  changes.sort((a, b) => {
    const sevDiff = severityOrder[a.severity] - severityOrder[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.path.localeCompare(b.path);
  });

  const counts: Record<DiffSeverity, number> = {
    BREAKING: 0,
    SUSPICIOUS: 0,
    MINOR: 0,
    PATCH: 0,
  };
  for (const c of changes) {
    counts[c.severity]++;
  }

  let recommendedBump: SemVerBump = "none";
  if (counts.BREAKING > 0) {
    recommendedBump = "major";
  } else if (counts.MINOR > 0 || counts.SUSPICIOUS > 0) {
    recommendedBump = "minor";
  } else if (counts.PATCH > 0) {
    recommendedBump = "patch";
  }

  return {
    baselineServer: {
      name: baseline.server.name,
      version: baseline.server.version,
      serverHash: baseline.integrity.serverHash,
    },
    currentServer: {
      name: current.server.name,
      version: current.server.version,
      serverHash: current.integrity.serverHash,
    },
    identical:
      baseline.integrity.serverHash === current.integrity.serverHash && changes.length === 0,
    recommendedBump,
    hasBreaking: counts.BREAKING > 0,
    hasSuspicious: counts.SUSPICIOUS > 0,
    counts,
    changes,
  };
}
