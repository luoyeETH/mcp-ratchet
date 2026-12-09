import { randomUUID } from "node:crypto";
import { createServer } from "node:http";

/**
 * Validates tool arguments against a JSON Schema subset so clean fixture
 * servers behave like well-engineered production MCP servers.
 */
export function validateArgsAgainstSchema(args, schema) {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return "Arguments must be a JSON object";
  }
  const props = schema?.properties ?? {};
  const required = schema?.required ?? [];

  for (const reqKey of required) {
    if (!Object.prototype.hasOwnProperty.call(args, reqKey) || args[reqKey] === undefined) {
      return `Missing required parameter: ${reqKey}`;
    }
  }

  if (schema?.additionalProperties === false) {
    for (const key of Object.keys(args)) {
      if (!Object.prototype.hasOwnProperty.call(props, key)) {
        return `Unexpected parameter: ${key}`;
      }
    }
  }

  for (const [key, propSchema] of Object.entries(props)) {
    if (!Object.prototype.hasOwnProperty.call(args, key) || args[key] === undefined) continue;
    const val = args[key];
    const allowedTypes = Array.isArray(propSchema.type)
      ? propSchema.type
      : propSchema.type
        ? [propSchema.type]
        : null;

    if (allowedTypes) {
      const actualType =
        val === null
          ? "null"
          : Array.isArray(val)
            ? "array"
            : typeof val === "number"
              ? Number.isInteger(val)
                ? "integer"
                : "number"
              : typeof val;

      const typeMatches =
        allowedTypes.includes(actualType) ||
        (actualType === "integer" && allowedTypes.includes("number"));

      if (!typeMatches) {
        return `Parameter "${key}" must be of type ${allowedTypes.join("|")}, got ${actualType}`;
      }
    }

    if (Array.isArray(propSchema.enum) && !propSchema.enum.includes(val)) {
      return `Parameter "${key}" must be one of ${JSON.stringify(propSchema.enum)}`;
    }

    if (typeof val === "string") {
      if (propSchema.minLength !== undefined && val.length < propSchema.minLength) {
        return `Parameter "${key}" length must be >= ${propSchema.minLength}`;
      }
      if (propSchema.maxLength !== undefined && val.length > propSchema.maxLength) {
        return `Parameter "${key}" length must be <= ${propSchema.maxLength}`;
      }
    }

    if (typeof val === "number") {
      if (propSchema.minimum !== undefined && val < propSchema.minimum) {
        return `Parameter "${key}" must be >= ${propSchema.minimum}`;
      }
      if (propSchema.maximum !== undefined && val > propSchema.maximum) {
        return `Parameter "${key}" must be <= ${propSchema.maximum}`;
      }
    }
  }

  return null;
}

/**
 * Starts a minimal spec-compliant MCP JSON-RPC 2.0 server over stdio (default)
 * or Streamable HTTP + optional SSE (`--http <port>` [`--sse`]).
 */
export function runMcpFixtureServer(config) {
  const {
    serverInfo,
    instructions,
    tools = [],
    resources = [],
    prompts = [],
    handlers = {},
    strictValidate = true,
  } = config;

  const toolMap = new Map(tools.map((t) => [t.name, t]));

  function handleRpc(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: msg?.id ?? null,
        error: { code: -32600, message: "Invalid Request" },
      };
    }

    // Notifications carry no id and expect no reply.
    if (msg.id === undefined) {
      return null;
    }

    const { id, method, params } = msg;

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: {
            tools: { listChanged: false },
            ...(resources.length > 0 ? { resources: { listChanged: false } } : {}),
            ...(prompts.length > 0 ? { prompts: { listChanged: false } } : {}),
          },
          serverInfo,
          ...(instructions !== undefined ? { instructions } : {}),
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools } };
    }

    if (method === "resources/list") {
      return { jsonrpc: "2.0", id, result: { resources } };
    }

    if (method === "prompts/list") {
      return { jsonrpc: "2.0", id, result: { prompts } };
    }

    if (method === "tools/call") {
      const toolName = params?.name;
      const args = params?.arguments ?? {};
      const tool = toolMap.get(toolName);
      if (!tool) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
        };
      }

      if (strictValidate) {
        const validationError = validateArgsAgainstSchema(args, tool.inputSchema);
        if (validationError) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: validationError },
          };
        }
      }

      const handler = handlers[toolName];
      if (!handler) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ ok: true, tool: toolName }) }],
          },
        };
      }

      const result = handler(args, { id });
      return { jsonrpc: "2.0", id, result };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  }

  // Parse CLI flags: --http [port] [--host 127.0.0.1] [--sse]
  const argv = process.argv.slice(2);
  const httpIdx = argv.indexOf("--http");

  if (httpIdx !== -1) {
    const portArg = argv[httpIdx + 1];
    const port = portArg && !portArg.startsWith("--") ? Number(portArg) : 8787;
    const hostIdx = argv.indexOf("--host");
    const host = hostIdx !== -1 && argv[hostIdx + 1] ? argv[hostIdx + 1] : "127.0.0.1";
    const useSse = argv.includes("--sse");
    const sessionId = `fixture-${randomUUID().slice(0, 8)}`;

    const server = createServer((req, res) => {
      if (req.method === "DELETE") {
        res.writeHead(204, { "Mcp-Session-Id": sessionId });
        res.end();
        return;
      }
      if (req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", serverInfo }));
        return;
      }
      if (req.method !== "POST") {
        res.writeHead(405, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Method Not Allowed" }));
        return;
      }

      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          const response = handleRpc(parsed);
          if (!response) {
            res.writeHead(202, { "Mcp-Session-Id": sessionId });
            res.end();
            return;
          }
          const accept = req.headers.accept ?? "";
          if (useSse && accept.includes("text/event-stream")) {
            res.writeHead(200, {
              "Content-Type": "text/event-stream",
              "Cache-Control": "no-cache",
              "Mcp-Session-Id": sessionId,
            });
            res.write(`event: message\ndata: ${JSON.stringify(response)}\n\n`);
            res.end();
          } else {
            res.writeHead(200, {
              "Content-Type": "application/json",
              "Mcp-Session-Id": sessionId,
            });
            res.end(JSON.stringify(response));
          }
        } catch (err) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        }
      });
    });

    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      process.stderr.write(`LISTENING http://${host}:${actualPort}/mcp\n`);
    });
    return;
  }

  // Stdio transport
  let buffer = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    buffer += chunk;
    let idx = buffer.indexOf("\n");
    while (idx !== -1) {
      const line = buffer.slice(0, idx).replace(/\r$/, "").trim();
      buffer = buffer.slice(idx + 1);
      if (line.length > 0) {
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          process.stdout.write(
            `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`
          );
          idx = buffer.indexOf("\n");
          continue;
        }
        const reply = handleRpc(msg);
        if (reply) {
          process.stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
      idx = buffer.indexOf("\n");
    }
  });
}
