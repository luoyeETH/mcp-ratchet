import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type {
  LockedPrompt,
  LockedResource,
  LockedTool,
  McpCapabilities,
  McpLockfile,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
} from "../types.js";
import type { McpClient } from "../transport/index.js";
import { RATCHET_VERSION } from "../version.js";
import {
  canonicalizeValue,
  extractSchemaDescriptions,
  normalizeJsonSchema,
  sha256Canonical,
  stripSchemaProse,
} from "./canonical.js";

export interface BuildLockfileInput {
  target: McpLockfile["target"];
  serverInfo: McpServerInfo;
  protocolVersion: string;
  capabilities: McpCapabilities;
  instructions?: string;
  tools: McpTool[];
  resources: McpResource[];
  prompts: McpPrompt[];
  generatedAt?: string;
}

export function lockTool(tool: McpTool): LockedTool {
  const inputSchema = normalizeJsonSchema(tool.inputSchema);
  const outputSchema = tool.outputSchema ? normalizeJsonSchema(tool.outputSchema) : undefined;
  const description = tool.description ?? "";
  const annotations = tool.annotations
    ? (canonicalizeValue(tool.annotations) as LockedTool["annotations"])
    : undefined;

  const schemaHash = sha256Canonical(stripSchemaProse(inputSchema));
  const outputSchemaHash = outputSchema ? sha256Canonical(stripSchemaProse(outputSchema)) : null;
  const descriptionPayload = {
    toolDescription: description,
    toolTitle: tool.title ?? null,
    inputDescriptions: extractSchemaDescriptions(inputSchema),
    outputDescriptions: outputSchema ? extractSchemaDescriptions(outputSchema) : {},
  };
  const descriptionHash = sha256Canonical(descriptionPayload);
  const annotationsHash = sha256Canonical(annotations ?? {});
  const combinedHash = sha256Canonical({
    name: tool.name,
    schemaHash,
    outputSchemaHash,
    descriptionHash,
    annotationsHash,
  });

  return {
    name: tool.name,
    ...(tool.title !== undefined ? { title: tool.title } : {}),
    description,
    inputSchema,
    ...(outputSchema !== undefined ? { outputSchema } : {}),
    ...(annotations !== undefined ? { annotations } : {}),
    hashes: {
      schemaHash,
      outputSchemaHash,
      descriptionHash,
      annotationsHash,
      combinedHash,
    },
  };
}

export function lockResource(resource: McpResource): LockedResource {
  const description = resource.description ?? "";
  const payload = {
    uri: resource.uri,
    name: resource.name,
    description,
    mimeType: resource.mimeType ?? null,
  };
  return {
    uri: resource.uri,
    name: resource.name,
    description,
    ...(resource.mimeType !== undefined ? { mimeType: resource.mimeType } : {}),
    hash: sha256Canonical(payload),
  };
}

export function lockPrompt(prompt: McpPrompt): LockedPrompt {
  const description = prompt.description ?? "";
  const args = (prompt.arguments ?? [])
    .map((arg) => ({
      name: arg.name,
      ...(arg.description !== undefined ? { description: arg.description } : {}),
      ...(arg.required !== undefined ? { required: arg.required } : {}),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const payload = {
    name: prompt.name,
    description,
    arguments: args,
  };
  return {
    name: prompt.name,
    description,
    arguments: args,
    hash: sha256Canonical(payload),
  };
}

export function buildLockfile(input: BuildLockfileInput): McpLockfile {
  const lockedTools: Record<string, LockedTool> = {};
  for (const tool of [...input.tools].sort((a, b) => a.name.localeCompare(b.name))) {
    lockedTools[tool.name] = lockTool(tool);
  }

  const lockedResources: Record<string, LockedResource> = {};
  for (const resource of [...input.resources].sort((a, b) => a.uri.localeCompare(b.uri))) {
    lockedResources[resource.uri] = lockResource(resource);
  }

  const lockedPrompts: Record<string, LockedPrompt> = {};
  for (const prompt of [...input.prompts].sort((a, b) => a.name.localeCompare(b.name))) {
    lockedPrompts[prompt.name] = lockPrompt(prompt);
  }

  const toolsHash = sha256Canonical(
    Object.fromEntries(
      Object.entries(lockedTools).map(([name, item]) => [name, item.hashes.combinedHash])
    )
  );
  const resourcesHash = sha256Canonical(
    Object.fromEntries(Object.entries(lockedResources).map(([uri, item]) => [uri, item.hash]))
  );
  const promptsHash = sha256Canonical(
    Object.fromEntries(Object.entries(lockedPrompts).map(([name, item]) => [name, item.hash]))
  );
  const serverHash = sha256Canonical({
    serverName: input.serverInfo.name,
    protocolVersion: input.protocolVersion,
    instructions: input.instructions ?? null,
    toolsHash,
    resourcesHash,
    promptsHash,
  });

  return {
    schemaVersion: "1.0.0",
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    ratchetVersion: RATCHET_VERSION,
    target: input.target,
    server: {
      name: input.serverInfo.name,
      version: input.serverInfo.version,
      protocolVersion: input.protocolVersion,
      capabilities: canonicalizeValue(input.capabilities) as McpCapabilities,
      ...(input.instructions !== undefined ? { instructions: input.instructions } : {}),
    },
    integrity: {
      serverHash,
      toolsHash,
      resourcesHash,
      promptsHash,
    },
    tools: lockedTools,
    resources: lockedResources,
    prompts: lockedPrompts,
  };
}

export async function captureSnapshot(client: McpClient): Promise<McpLockfile> {
  await client.connect();
  const [tools, resources, prompts] = await Promise.all([
    client.listTools(),
    client.listResources(),
    client.listPrompts(),
  ]);

  return buildLockfile({
    target: client.transport.targetDescriptor,
    serverInfo: client.serverInfo,
    protocolVersion: client.protocolVersion,
    capabilities: client.capabilities,
    instructions: client.instructions,
    tools,
    resources,
    prompts,
  });
}

export interface IntegrityCheckResult {
  valid: boolean;
  mismatches: string[];
}

export function verifyLockfileIntegrity(lockfile: McpLockfile): IntegrityCheckResult {
  const rebuilt = buildLockfile({
    target: lockfile.target,
    serverInfo: { name: lockfile.server.name, version: lockfile.server.version },
    protocolVersion: lockfile.server.protocolVersion,
    capabilities: lockfile.server.capabilities,
    instructions: lockfile.server.instructions,
    tools: Object.values(lockfile.tools),
    resources: Object.values(lockfile.resources),
    prompts: Object.values(lockfile.prompts),
    generatedAt: lockfile.generatedAt,
  });

  const mismatches: string[] = [];
  if (rebuilt.integrity.toolsHash !== lockfile.integrity.toolsHash) {
    mismatches.push(`toolsHash mismatch: expected ${rebuilt.integrity.toolsHash}, got ${lockfile.integrity.toolsHash}`);
  }
  if (rebuilt.integrity.resourcesHash !== lockfile.integrity.resourcesHash) {
    mismatches.push(
      `resourcesHash mismatch: expected ${rebuilt.integrity.resourcesHash}, got ${lockfile.integrity.resourcesHash}`
    );
  }
  if (rebuilt.integrity.promptsHash !== lockfile.integrity.promptsHash) {
    mismatches.push(
      `promptsHash mismatch: expected ${rebuilt.integrity.promptsHash}, got ${lockfile.integrity.promptsHash}`
    );
  }
  if (rebuilt.integrity.serverHash !== lockfile.integrity.serverHash) {
    mismatches.push(
      `serverHash mismatch: expected ${rebuilt.integrity.serverHash}, got ${lockfile.integrity.serverHash}`
    );
  }

  for (const [name, tool] of Object.entries(lockfile.tools)) {
    const expected = rebuilt.tools[name];
    if (!expected || expected.hashes.combinedHash !== tool.hashes.combinedHash) {
      mismatches.push(`tool "${name}" hash mismatch`);
    }
  }

  return { valid: mismatches.length === 0, mismatches };
}

export function serializeLockfile(lockfile: McpLockfile): string {
  return `${JSON.stringify(lockfile, null, 2)}\n`;
}

export function parseLockfile(raw: string): McpLockfile {
  const parsed = JSON.parse(raw) as Partial<McpLockfile>;
  if (parsed.schemaVersion !== "1.0.0" || !parsed.server || !parsed.integrity || !parsed.tools) {
    throw new Error("Invalid mcp-lock.json format: missing required top-level fields");
  }
  return parsed as McpLockfile;
}

export async function writeLockfile(filePath: string, lockfile: McpLockfile): Promise<void> {
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, serializeLockfile(lockfile), "utf8");
}

export async function readLockfile(filePath: string): Promise<McpLockfile> {
  const raw = await readFile(filePath, "utf8");
  return parseLockfile(raw);
}
