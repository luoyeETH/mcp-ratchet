import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { Cassette } from "../types.js";
import { canonicalizeValue, sha256Canonical } from "../lockfile/canonical.js";

/**
 * Computes a deterministic request hash for cassette recording and replay.
 * For `initialize`, volatile `clientInfo` fields are normalized out so any
 * MCP client can replay the recorded handshake cleanly.
 */
export function computeRequestHash(method: string, params?: unknown): string {
  if (method === "initialize") {
    return sha256Canonical({ method: "initialize" });
  }
  const normalizedParams = params === undefined ? {} : canonicalizeValue(params);
  return sha256Canonical({ method, params: normalizedParams });
}

export function serializeCassette(cassette: Cassette): string {
  return `${JSON.stringify(cassette, null, 2)}\n`;
}

export function parseCassette(raw: string): Cassette {
  const parsed = JSON.parse(raw) as Partial<Cassette>;
  if (parsed.format !== "ratchet-cassette/1.0" || !Array.isArray(parsed.entries) || !parsed.server) {
    throw new Error("Invalid cassette file: expected format \"ratchet-cassette/1.0\" with server and entries");
  }
  return parsed as Cassette;
}

export async function writeCassette(filePath: string, cassette: Cassette): Promise<void> {
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, serializeCassette(cassette), "utf8");
}

export async function readCassette(filePath: string): Promise<Cassette> {
  const raw = await readFile(filePath, "utf8");
  return parseCassette(raw);
}
