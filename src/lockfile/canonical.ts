import { createHash } from "node:crypto";
import type { JsonSchema } from "../types.js";

/**
 * Recursively canonicalizes any JSON-compatible value by sorting object keys
 * lexicographically and stripping undefined fields.
 */
export function canonicalizeValue(value: unknown): unknown {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  const keys = Object.keys(obj).sort();
  for (const key of keys) {
    const entry = obj[key];
    if (entry !== undefined) {
      sorted[key] = canonicalizeValue(entry);
    }
  }
  return sorted;
}

/**
 * Deterministic canonical JSON encoding (compact, sorted keys).
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

/**
 * Computes a prefixed SHA-256 digest over canonical UTF-8 text.
 */
export function sha256Text(text: string): string {
  const hex = createHash("sha256").update(text, "utf8").digest("hex");
  return `sha256:${hex}`;
}

/**
 * Computes a prefixed SHA-256 digest over a canonicalized JSON value.
 */
export function sha256Canonical(value: unknown): string {
  return sha256Text(canonicalJson(value));
}

/**
 * Normalizes a JSON Schema deterministically while preserving all semantic
 * constraints and descriptions.
 */
export function normalizeJsonSchema(schema: JsonSchema | undefined): JsonSchema {
  if (!schema || typeof schema !== "object") {
    return { type: "object", properties: {} };
  }

  const out: Record<string, unknown> = {};
  const keys = Object.keys(schema).sort();

  for (const key of keys) {
    const val = schema[key];
    if (val === undefined) continue;

    if (key === "required" && Array.isArray(val)) {
      const uniqueSorted = [...new Set(val.filter((item): item is string => typeof item === "string"))].sort();
      if (uniqueSorted.length > 0) {
        out[key] = uniqueSorted;
      }
      continue;
    }

    if (key === "type" && Array.isArray(val)) {
      out[key] = [...new Set(val.filter((item): item is string => typeof item === "string"))].sort();
      continue;
    }

    if (key === "properties" && typeof val === "object" && val !== null && !Array.isArray(val)) {
      const props = val as Record<string, JsonSchema>;
      const normalizedProps: Record<string, JsonSchema> = {};
      for (const propName of Object.keys(props).sort()) {
        const propSchema = props[propName];
        if (propSchema !== undefined) {
          normalizedProps[propName] = normalizeJsonSchema(propSchema);
        }
      }
      out[key] = normalizedProps;
      continue;
    }

    if (key === "items") {
      if (Array.isArray(val)) {
        out[key] = val.map((item) => normalizeJsonSchema(item as JsonSchema));
      } else if (typeof val === "object" && val !== null) {
        out[key] = normalizeJsonSchema(val as JsonSchema);
      }
      continue;
    }

    if ((key === "anyOf" || key === "oneOf" || key === "allOf") && Array.isArray(val)) {
      out[key] = val.map((branch) => normalizeJsonSchema(branch as JsonSchema));
      continue;
    }

    if (key === "additionalProperties" && typeof val === "object" && val !== null) {
      out[key] = normalizeJsonSchema(val as JsonSchema);
      continue;
    }

    out[key] = canonicalizeValue(val);
  }

  return out as JsonSchema;
}

/**
 * Strips prose-only fields (`description`, `title`) from a JSON Schema so
 * purely structural contract hashes can be distinguished from description
 * mutations (such as rug-pull prompt injections).
 */
export function stripSchemaProse(schema: JsonSchema | undefined): JsonSchema {
  if (!schema || typeof schema !== "object") {
    return { type: "object", properties: {} };
  }

  const normalized = normalizeJsonSchema(schema);
  const out: Record<string, unknown> = {};

  for (const key of Object.keys(normalized).sort()) {
    if (key === "description" || key === "title" || key === "$comment") {
      continue;
    }
    const val = normalized[key];
    if (key === "properties" && typeof val === "object" && val !== null && !Array.isArray(val)) {
      const props = val as Record<string, JsonSchema>;
      const strippedProps: Record<string, JsonSchema> = {};
      for (const propName of Object.keys(props).sort()) {
        const propSchema = props[propName];
        if (propSchema !== undefined) {
          strippedProps[propName] = stripSchemaProse(propSchema);
        }
      }
      out[key] = strippedProps;
      continue;
    }
    if (key === "items") {
      if (Array.isArray(val)) {
        out[key] = val.map((item) => stripSchemaProse(item as JsonSchema));
      } else if (typeof val === "object" && val !== null) {
        out[key] = stripSchemaProse(val as JsonSchema);
      }
      continue;
    }
    if ((key === "anyOf" || key === "oneOf" || key === "allOf") && Array.isArray(val)) {
      out[key] = val.map((branch) => stripSchemaProse(branch as JsonSchema));
      continue;
    }
    if (key === "additionalProperties" && typeof val === "object" && val !== null) {
      out[key] = stripSchemaProse(val as JsonSchema);
      continue;
    }
    out[key] = val;
  }

  return out as JsonSchema;
}

/**
 * Extracts all description/title strings from a tool and its nested parameter
 * schemas into a deterministic map keyed by schema path.
 */
export function extractSchemaDescriptions(
  schema: JsonSchema | undefined,
  prefix = "$"
): Record<string, string> {
  const result: Record<string, string> = {};
  if (!schema || typeof schema !== "object") return result;

  if (typeof schema.description === "string") {
    result[`${prefix}.description`] = schema.description;
  }
  if (typeof schema.title === "string") {
    result[`${prefix}.title`] = schema.title;
  }

  if (schema.properties && typeof schema.properties === "object") {
    for (const propName of Object.keys(schema.properties).sort()) {
      const propSchema = schema.properties[propName];
      if (propSchema) {
        Object.assign(result, extractSchemaDescriptions(propSchema, `${prefix}.properties.${propName}`));
      }
    }
  }

  if (schema.items) {
    if (Array.isArray(schema.items)) {
      schema.items.forEach((item, idx) => {
        Object.assign(result, extractSchemaDescriptions(item, `${prefix}.items[${idx}]`));
      });
    } else if (typeof schema.items === "object") {
      Object.assign(result, extractSchemaDescriptions(schema.items, `${prefix}.items`));
    }
  }

  for (const combinator of ["anyOf", "oneOf", "allOf"] as const) {
    const branches = schema[combinator];
    if (Array.isArray(branches)) {
      branches.forEach((branch, idx) => {
        Object.assign(result, extractSchemaDescriptions(branch, `${prefix}.${combinator}[${idx}]`));
      });
    }
  }

  return result;
}
