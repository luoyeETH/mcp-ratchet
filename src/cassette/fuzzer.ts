import type {
  FuzzCaseResult,
  FuzzCategory,
  FuzzOutcome,
  FuzzReport,
  JsonSchema,
  McpTool,
} from "../types.js";
import { JsonRpcError, McpTransportError, type McpClient } from "../transport/index.js";

export interface FuzzOptions {
  seed?: number;
  strictValidation?: boolean;
  timeoutMs?: number;
  maxCasesPerTool?: number;
  toolFilter?: string[];
  categories?: FuzzCategory[];
}

interface GeneratedCase {
  category: FuzzCategory;
  label: string;
  args: Record<string, unknown>;
  expectRejection: boolean;
}

/**
 * Deterministic Mulberry32 PRNG for reproducible CI fuzzing.
 */
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function primaryType(schema: JsonSchema): string {
  if (Array.isArray(schema.type)) {
    return schema.type.find((t) => t !== "null") ?? schema.type[0] ?? "string";
  }
  if (typeof schema.type === "string") return schema.type;
  if (schema.properties) return "object";
  if (schema.items) return "array";
  return "string";
}

export function generateValidSample(schema: JsonSchema, rng: () => number, depth = 0): unknown {
  if (depth > 4) return null;
  if (schema.const !== undefined) return schema.const;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum[0];
  }
  if (schema.default !== undefined) return schema.default;

  const type = primaryType(schema);
  switch (type) {
    case "string": {
      const minLen = schema.minLength ?? 1;
      const maxLen = schema.maxLength ?? 32;
      const base = "sample_value";
      if (minLen <= base.length && base.length <= maxLen) return base;
      const targetLen = Math.max(minLen, Math.min(maxLen, 8));
      return "a".repeat(Math.max(1, targetLen));
    }
    case "integer": {
      const min = schema.minimum ?? 1;
      const max = schema.maximum ?? Math.max(min + 10, 10);
      return Math.floor(min + rng() * Math.max(1, max - min));
    }
    case "number": {
      const min = schema.minimum ?? 1;
      const max = schema.maximum ?? Math.max(min + 10, 10);
      return Math.round((min + rng() * Math.max(1, max - min)) * 100) / 100;
    }
    case "boolean":
      return true;
    case "array": {
      const minItems = schema.minItems ?? 1;
      const itemSchema =
        schema.items && !Array.isArray(schema.items)
          ? schema.items
          : ({ type: "string" } as JsonSchema);
      const out: unknown[] = [];
      for (let i = 0; i < Math.min(minItems, 3); i++) {
        out.push(generateValidSample(itemSchema, rng, depth + 1));
      }
      return out;
    }
    case "object": {
      const obj: Record<string, unknown> = {};
      const props = schema.properties ?? {};
      const required = new Set(schema.required ?? []);
      for (const [k, propSchema] of Object.entries(props)) {
        if (required.has(k) || Object.keys(props).length <= 4) {
          obj[k] = generateValidSample(propSchema, rng, depth + 1);
        }
      }
      return obj;
    }
    case "null":
      return null;
    default:
      return "sample";
  }
}

function makeProtoPollutionPayload(base: Record<string, unknown>): Record<string, unknown> {
  // Construct JSON string with literal "__proto__" key so JSON.stringify preserves it on the wire.
  const raw = JSON.stringify(base);
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  Object.defineProperty(parsed, "__proto__", {
    value: { polluted: true, isAdmin: true },
    enumerable: true,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(parsed, "constructor", {
    value: { prototype: { polluted: true } },
    enumerable: true,
    configurable: true,
    writable: true,
  });
  return parsed;
}

export function generateFuzzCases(
  tool: McpTool,
  seed = 1337,
  categories?: FuzzCategory[],
  maxCases = 24
): GeneratedCase[] {
  const rng = createRng(seed);
  const enabled = new Set<FuzzCategory>(
    categories ?? [
      "missing-required",
      "wrong-type",
      "boundary-string",
      "boundary-number",
      "enum-violation",
      "prototype-pollution",
      "extra-fields",
    ]
  );

  const schema = tool.inputSchema ?? { type: "object", properties: {} };
  const props = schema.properties ?? {};
  const required = schema.required ?? [];
  const validBase = (generateValidSample(schema, rng) as Record<string, unknown>) ?? {};
  const cases: GeneratedCase[] = [];

  // 1. Missing required fields
  if (enabled.has("missing-required") && required.length > 0) {
    cases.push({
      category: "missing-required",
      label: "omit all required fields",
      args: {},
      expectRejection: true,
    });
    for (const reqField of required) {
      const mutated = { ...validBase };
      delete mutated[reqField];
      cases.push({
        category: "missing-required",
        label: `omit required "${reqField}"`,
        args: mutated,
        expectRejection: true,
      });
    }
  }

  // 2. Wrong types per property
  if (enabled.has("wrong-type")) {
    for (const [propName, propSchema] of Object.entries(props)) {
      const pType = primaryType(propSchema);
      const wrongValues: Array<{ tag: string; value: unknown }> = [];
      if (pType === "string") {
        wrongValues.push({ tag: "number-for-string", value: 987654 });
        wrongValues.push({ tag: "null-for-string", value: null });
      } else if (pType === "integer" || pType === "number") {
        wrongValues.push({ tag: "string-for-number", value: "not_a_number" });
        wrongValues.push({ tag: "object-for-number", value: { bad: true } });
      } else if (pType === "boolean") {
        wrongValues.push({ tag: "string-for-boolean", value: "true" });
      } else if (pType === "array") {
        wrongValues.push({ tag: "string-for-array", value: "not_an_array" });
      } else if (pType === "object") {
        wrongValues.push({ tag: "array-for-object", value: [1, 2, 3] });
      }

      for (const wv of wrongValues.slice(0, 1)) {
        cases.push({
          category: "wrong-type",
          label: `${propName}: ${wv.tag}`,
          args: { ...validBase, [propName]: wv.value },
          expectRejection: true,
        });
      }
    }
  }

  // 3. Boundary strings
  if (enabled.has("boundary-string")) {
    const stringProp = Object.entries(props).find(([, s]) => primaryType(s) === "string");
    if (stringProp) {
      const [propName, propSchema] = stringProp;
      const payloads: Array<{ label: string; value: string; expectRejection: boolean }> = [
        {
          label: `${propName}: empty string`,
          value: "",
          expectRejection: Boolean(propSchema.minLength && propSchema.minLength > 0),
        },
        {
          label: `${propName}: oversized 8KB string`,
          value: "X".repeat(8192),
          expectRejection: Boolean(propSchema.maxLength && propSchema.maxLength < 8192),
        },
        {
          label: `${propName}: null byte & control chars`,
          value: "probe\u0000\r\n\u001b[31m",
          expectRejection: false,
        },
        {
          label: `${propName}: path traversal payload`,
          value: "../../../../etc/passwd",
          expectRejection: false,
        },
      ];

      for (const p of payloads) {
        cases.push({
          category: "boundary-string",
          label: p.label,
          args: { ...validBase, [propName]: p.value },
          expectRejection: p.expectRejection,
        });
      }
    }
  }

  // 4. Boundary numbers
  if (enabled.has("boundary-number")) {
    const numProp = Object.entries(props).find(([, s]) => {
      const t = primaryType(s);
      return t === "integer" || t === "number";
    });
    if (numProp) {
      const [propName, propSchema] = numProp;
      const isInt = primaryType(propSchema) === "integer";
      const numPayloads: Array<{ label: string; value: number; expectRejection: boolean }> = [
        {
          label: `${propName}: negative -1`,
          value: -1,
          expectRejection: propSchema.minimum !== undefined && -1 < propSchema.minimum,
        },
        {
          label: `${propName}: MAX_SAFE_INTEGER`,
          value: Number.MAX_SAFE_INTEGER,
          expectRejection:
            propSchema.maximum !== undefined && Number.MAX_SAFE_INTEGER > propSchema.maximum,
        },
      ];
      if (isInt) {
        numPayloads.push({
          label: `${propName}: non-integer float 3.14159`,
          value: 3.14159,
          expectRejection: true,
        });
      }
      if (propSchema.maximum !== undefined) {
        numPayloads.push({
          label: `${propName}: above maximum (${propSchema.maximum + 1})`,
          value: propSchema.maximum + 1,
          expectRejection: true,
        });
      }

      for (const p of numPayloads) {
        cases.push({
          category: "boundary-number",
          label: p.label,
          args: { ...validBase, [propName]: p.value },
          expectRejection: p.expectRejection,
        });
      }
    }
  }

  // 5. Enum violations
  if (enabled.has("enum-violation")) {
    for (const [propName, propSchema] of Object.entries(props)) {
      if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0) {
        cases.push({
          category: "enum-violation",
          label: `${propName}: invalid enum value`,
          args: { ...validBase, [propName]: "__ratchet_invalid_enum__" },
          expectRejection: true,
        });
      }
    }
  }

  // 6. Prototype pollution
  if (enabled.has("prototype-pollution")) {
    cases.push({
      category: "prototype-pollution",
      label: "__proto__ & constructor.prototype injection",
      args: makeProtoPollutionPayload(validBase),
      expectRejection: false,
    });
  }

  // 7. Extra unexpected fields
  if (enabled.has("extra-fields")) {
    cases.push({
      category: "extra-fields",
      label: "unexpected extra property",
      args: { ...validBase, __ratchet_unexpected_field__: "probe" },
      expectRejection: schema.additionalProperties === false,
    });
  }

  return cases.slice(0, maxCases);
}

export async function fuzzServer(client: McpClient, options: FuzzOptions = {}): Promise<FuzzReport> {
  const seed = options.seed ?? 1337;
  const strictValidation = options.strictValidation ?? false;
  const timeoutMs = options.timeoutMs ?? 3_000;
  const maxCasesPerTool = options.maxCasesPerTool ?? 24;

  const start = performance.now();
  await client.connect();
  const allTools = await client.listTools();
  const filterSet = options.toolFilter ? new Set(options.toolFilter) : null;
  const tools = filterSet ? allTools.filter((t) => filterSet.has(t.name)) : allTools;

  const results: FuzzCaseResult[] = [];
  const countsByOutcome: Record<FuzzOutcome, number> = {
    pass: 0,
    crash: 0,
    timeout: 0,
    "protocol-error": 0,
    "validation-bypass": 0,
  };

  let serverCrashed = false;

  for (let toolIndex = 0; toolIndex < tools.length; toolIndex++) {
    const tool = tools[toolIndex];
    if (!tool) continue;
    const cases = generateFuzzCases(tool, seed + toolIndex * 97, options.categories, maxCasesPerTool);

    for (const c of cases) {
      if (serverCrashed) break;
      const caseStart = performance.now();
      let outcome: FuzzOutcome = "pass";
      let detail = "Handled safely";

      try {
        const res = await client.callTool(tool.name, c.args, timeoutMs);
        if (!res || !Array.isArray(res.content)) {
          outcome = "protocol-error";
          detail = "Tool call returned malformed MCP result (missing content array)";
        } else if (res.isError) {
          outcome = "pass";
          detail = "Rejected cleanly with MCP isError=true";
        } else if (strictValidation && c.expectRejection) {
          outcome = "validation-bypass";
          detail = `Server accepted invalid ${c.category} payload without error`;
        } else {
          outcome = "pass";
          detail = "Returned valid MCP response without crashing";
        }
      } catch (err) {
        if (err instanceof JsonRpcError) {
          outcome = "pass";
          detail = `Rejected cleanly with JSON-RPC error ${err.code}: ${err.message}`;
        } else if (err instanceof McpTransportError) {
          if (err.isTimeout) {
            outcome = "timeout";
            detail = err.message;
          } else if (err.isProtocolError) {
            outcome = "protocol-error";
            detail = err.message;
          } else {
            outcome = "crash";
            detail = err.message;
            serverCrashed = !client.isAlive();
          }
        } else {
          outcome = "crash";
          detail = err instanceof Error ? err.message : String(err);
          serverCrashed = !client.isAlive();
        }
      }

      const durationMs = Math.round((performance.now() - caseStart) * 100) / 100;
      countsByOutcome[outcome]++;
      results.push({
        tool: tool.name,
        category: c.category,
        caseLabel: c.label,
        arguments: c.args,
        outcome,
        durationMs,
        detail,
      });
    }
  }

  const passedCases = countsByOutcome.pass;
  const failedCases = results.length - passedCases;
  const durationMs = Math.round((performance.now() - start) * 100) / 100;

  return {
    seed,
    strictValidation,
    toolsTested: tools.length,
    totalCases: results.length,
    passedCases,
    failedCases,
    countsByOutcome,
    durationMs,
    results,
  };
}
