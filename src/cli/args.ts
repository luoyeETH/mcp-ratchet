export interface ParsedArgs {
  command?: string;
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
  passthroughCommand: string[];
}

const VALUE_FLAGS = new Set([
  "url",
  "header",
  "H",
  "output",
  "o",
  "out-dir",
  "lockfile",
  "l",
  "against",
  "snapshot",
  "cassette",
  "contracts",
  "format",
  "f",
  "fail-on",
  "max-tokens",
  "max-tool-tokens",
  "ambiguity-threshold",
  "seed",
  "timeout",
  "max-cases",
  "tools",
  "sarif-out",
  "html-out",
  "markdown-out",
  "json-out",
  "call",
  "port",
  "host",
  "cwd",
]);

const MULTI_FLAGS = new Set(["header", "H", "call"]);

const SHORT_TO_LONG: Record<string, string> = {
  o: "output",
  l: "lockfile",
  f: "format",
  h: "help",
  v: "version",
  H: "header",
};

export function parseCliArgs(argv: string[]): ParsedArgs {
  const dashDashIdx = argv.indexOf("--");
  const mainTokens = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const passthroughCommand = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const positionals: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};

  for (let i = 0; i < mainTokens.length; i++) {
    const token = mainTokens[i];
    if (token === undefined) continue;

    if (token.startsWith("--") && token.length > 2) {
      const eqIdx = token.indexOf("=");
      const rawKey = eqIdx === -1 ? token.slice(2) : token.slice(2, eqIdx);
      const inlineVal = eqIdx === -1 ? undefined : token.slice(eqIdx + 1);

      if (inlineVal !== undefined) {
        setFlag(flags, rawKey, inlineVal);
      } else if (VALUE_FLAGS.has(rawKey)) {
        const next = mainTokens[i + 1];
        if (next === undefined) {
          throw new Error(`Flag --${rawKey} requires a value`);
        }
        i++;
        setFlag(flags, rawKey, next);
      } else {
        flags[rawKey] = true;
      }
      continue;
    }

    if (token.startsWith("-") && token.length === 2) {
      const short = token.slice(1);
      const mapped = SHORT_TO_LONG[short] ?? short;
      if (VALUE_FLAGS.has(short) || VALUE_FLAGS.has(mapped)) {
        const next = mainTokens[i + 1];
        if (next === undefined) {
          throw new Error(`Flag -${short} requires a value`);
        }
        i++;
        setFlag(flags, mapped, next);
      } else {
        flags[mapped] = true;
      }
      continue;
    }

    positionals.push(token);
  }

  const command = positionals.shift();
  return { command, positionals, flags, passthroughCommand };
}

function setFlag(
  flags: Record<string, string | boolean | string[]>,
  key: string,
  value: string
): void {
  if (MULTI_FLAGS.has(key)) {
    const existing = flags[key];
    if (Array.isArray(existing)) {
      existing.push(value);
    } else if (typeof existing === "string") {
      flags[key] = [existing, value];
    } else {
      flags[key] = [value];
    }
    return;
  }
  flags[key] = value;
}

export function getStringFlag(
  flags: ParsedArgs["flags"],
  name: string
): string | undefined {
  const val = flags[name];
  if (typeof val === "string") return val;
  if (Array.isArray(val)) return val[val.length - 1];
  return undefined;
}

export function getMultiStringFlag(flags: ParsedArgs["flags"], name: string): string[] {
  const val = flags[name];
  if (Array.isArray(val)) return val;
  if (typeof val === "string") return [val];
  return [];
}

export function getBoolFlag(flags: ParsedArgs["flags"], name: string): boolean {
  const val = flags[name];
  if (typeof val === "boolean") return val;
  if (typeof val === "string") return val === "true" || val === "1";
  return false;
}

export function getNumberFlag(
  flags: ParsedArgs["flags"],
  name: string
): number | undefined {
  const raw = getStringFlag(flags, name);
  if (raw === undefined) return undefined;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid numeric value for --${name}: "${raw}"`);
  }
  return parsed;
}
