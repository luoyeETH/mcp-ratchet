import { readFile } from "node:fs/promises";
import { parse as parseYaml } from "yaml";
import type {
  ContractCaseResult,
  ContractRunReport,
  ContractSuite,
  ContractTestCase,
  McpToolCallResult,
} from "../types.js";
import { JsonRpcError, type McpClient } from "../transport/index.js";

function extractText(result: McpToolCallResult): string {
  if (!Array.isArray(result.content)) return "";
  return result.content
    .map((item) => (typeof item.text === "string" ? item.text : ""))
    .filter(Boolean)
    .join("\n");
}

function deepSubsetMatch(actual: unknown, expected: unknown): boolean {
  if (expected === actual) return true;
  if (typeof expected !== "object" || expected === null) return false;
  if (typeof actual !== "object" || actual === null) return false;

  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) return false;
    return expected.every((item, idx) => deepSubsetMatch(actual[idx], item));
  }

  const actualObj = actual as Record<string, unknown>;
  const expectedObj = expected as Record<string, unknown>;
  for (const [k, v] of Object.entries(expectedObj)) {
    if (!(k in actualObj) || !deepSubsetMatch(actualObj[k], v)) {
      return false;
    }
  }
  return true;
}

export function parseContractSuite(raw: string): ContractSuite {
  const parsed = parseYaml(raw) as Partial<ContractSuite>;
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.cases)) {
    throw new Error("Invalid contract suite: expected an object with a \"cases\" array");
  }
  for (const [idx, c] of parsed.cases.entries()) {
    if (!c || typeof c.name !== "string" || typeof c.tool !== "string" || !c.assert) {
      throw new Error(`Invalid contract case at index ${idx}: requires name, tool, and assert`);
    }
  }
  return {
    name: typeof parsed.name === "string" ? parsed.name : "Unnamed Contract Suite",
    ...(typeof parsed.description === "string" ? { description: parsed.description } : {}),
    cases: parsed.cases as ContractTestCase[],
  };
}

export async function loadContractSuite(filePath: string): Promise<ContractSuite> {
  const raw = await readFile(filePath, "utf8");
  return parseContractSuite(raw);
}

export async function runContractSuite(
  client: McpClient,
  suite: ContractSuite,
  timeoutMs = 10_000
): Promise<ContractRunReport> {
  await client.connect();
  const suiteStart = performance.now();
  const results: ContractCaseResult[] = [];

  for (const testCase of suite.cases) {
    const caseStart = performance.now();
    const failures: string[] = [];
    const assert = testCase.assert;

    let rpcError: JsonRpcError | null = null;
    let unexpectedError: Error | null = null;
    let callResult: McpToolCallResult | null = null;

    try {
      callResult = await client.callTool(testCase.tool, testCase.arguments ?? {}, timeoutMs);
    } catch (err) {
      if (err instanceof JsonRpcError) {
        rpcError = err;
      } else {
        unexpectedError = err instanceof Error ? err : new Error(String(err));
      }
    }

    const durationMs = Math.round((performance.now() - caseStart) * 100) / 100;

    if (unexpectedError) {
      failures.push(`Transport/runtime error: ${unexpectedError.message}`);
    } else if (assert.expectError) {
      const gotToolError = Boolean(callResult?.isError);
      if (!rpcError && !gotToolError) {
        failures.push("Expected tool call to fail, but it succeeded");
      }
      if (assert.errorCode !== undefined && (!rpcError || rpcError.code !== assert.errorCode)) {
        failures.push(
          `Expected JSON-RPC error code ${assert.errorCode}, got ${rpcError ? rpcError.code : "none"}`
        );
      }
    } else if (rpcError) {
      failures.push(`Unexpected JSON-RPC error ${rpcError.code}: ${rpcError.message}`);
    }

    if (callResult) {
      if (assert.isError !== undefined && Boolean(callResult.isError) !== assert.isError) {
        failures.push(`Expected isError=${String(assert.isError)}, got ${String(Boolean(callResult.isError))}`);
      }

      const text = extractText(callResult);

      if (assert.textContains !== undefined) {
        const expectedList = Array.isArray(assert.textContains)
          ? assert.textContains
          : [assert.textContains];
        for (const needle of expectedList) {
          if (!text.includes(needle)) {
            failures.push(`Response text missing expected substring: ${JSON.stringify(needle)}`);
          }
        }
      }

      if (assert.textNotContains !== undefined) {
        const forbiddenList = Array.isArray(assert.textNotContains)
          ? assert.textNotContains
          : [assert.textNotContains];
        for (const needle of forbiddenList) {
          if (text.includes(needle)) {
            failures.push(`Response text contained forbidden substring: ${JSON.stringify(needle)}`);
          }
        }
      }

      if (assert.textMatches !== undefined) {
        const re = new RegExp(assert.textMatches);
        if (!re.test(text)) {
          failures.push(`Response text did not match regex /${assert.textMatches}/`);
        }
      }

      if (assert.jsonEquals !== undefined) {
        let parsedJson: unknown = callResult.structuredContent;
        if (parsedJson === undefined) {
          try {
            parsedJson = JSON.parse(text);
          } catch {
            failures.push("Expected JSON response body, but text was not valid JSON");
          }
        }
        if (parsedJson !== undefined && !deepSubsetMatch(parsedJson, assert.jsonEquals)) {
          failures.push(
            `JSON response did not match expected subset ${JSON.stringify(assert.jsonEquals)}`
          );
        }
      }
    }

    if (assert.maxLatencyMs !== undefined && durationMs > assert.maxLatencyMs) {
      failures.push(`Latency ${durationMs}ms exceeded maxLatencyMs=${assert.maxLatencyMs}ms`);
    }

    results.push({
      name: testCase.name,
      tool: testCase.tool,
      passed: failures.length === 0,
      durationMs,
      failures,
    });
  }

  const passed = results.filter((r) => r.passed).length;
  const durationMs = Math.round((performance.now() - suiteStart) * 100) / 100;

  return {
    suiteName: suite.name,
    total: results.length,
    passed,
    failed: results.length - passed,
    durationMs,
    results,
  };
}
