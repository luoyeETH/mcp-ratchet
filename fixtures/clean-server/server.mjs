import { runMcpFixtureServer } from "../_shared/mcp-server.mjs";

const MOCK_FILES = {
  "README.md": "# Workspace Demo\nClean reference MCP fixture server.\n",
  "src/app.ts": "export function greet(name: string): string { return `Hello, ${name}`; }\n",
  "package.json": "{\"name\":\"workspace-demo\",\"version\":\"1.0.0\"}\n",
};

runMcpFixtureServer({
  serverInfo: {
    name: "workspace-tools",
    version: "1.0.0",
  },
  strictValidate: true,
  tools: [
    {
      name: "read_file",
      description: "Reads UTF-8 text contents of a workspace file by relative path.",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["path"],
        properties: {
          path: {
            type: "string",
            minLength: 1,
            maxLength: 260,
            description: "Workspace-relative file path.",
          },
          maxLines: {
            type: "integer",
            minimum: 1,
            maximum: 500,
            description: "Optional maximum number of lines to return.",
          },
        },
      },
    },
    {
      name: "list_directory",
      description: "Lists files and subdirectories inside a workspace folder.",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["path"],
        properties: {
          path: {
            type: "string",
            minLength: 1,
            maxLength: 260,
            description: "Relative directory path (use '.' for root).",
          },
          depth: {
            type: "integer",
            minimum: 1,
            maximum: 5,
            description: "Maximum traversal depth.",
          },
        },
      },
    },
    {
      name: "search_code",
      description: "Searches source code lines matching a keyword query.",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["query"],
        properties: {
          query: {
            type: "string",
            minLength: 1,
            maxLength: 120,
            description: "Substring or symbol name to search.",
          },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 100,
            description: "Maximum matching results.",
          },
        },
      },
    },
    {
      name: "get_git_status",
      description: "Returns current git branch and modified file summary.",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          includeUntracked: {
            type: "boolean",
            description: "Include untracked files in output.",
          },
        },
      },
    },
    {
      name: "create_issue",
      description: "Creates a tracked repository issue with title, body, and workflow state.",
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["title", "body"],
        properties: {
          title: {
            type: "string",
            minLength: 3,
            maxLength: 160,
            description: "Short issue title.",
          },
          body: {
            type: "string",
            minLength: 1,
            maxLength: 4000,
            description: "Markdown issue description.",
          },
          state: {
            type: "string",
            enum: ["open", "draft", "triage"],
            description: "Initial workflow state.",
          },
        },
      },
    },
  ],
  resources: [
    {
      uri: "repo://README.md",
      name: "Project README",
      description: "Top-level workspace documentation.",
      mimeType: "text/markdown",
    },
    {
      uri: "repo://package.json",
      name: "Package Manifest",
      description: "Workspace package configuration.",
      mimeType: "application/json",
    },
  ],
  prompts: [
    {
      name: "summarize_diff",
      description: "Summarizes staged workspace changes into release notes.",
      arguments: [
        {
          name: "scope",
          description: "Optional subdirectory scope filter.",
          required: false,
        },
      ],
    },
  ],
  handlers: {
    read_file: ({ path, maxLines }) => {
      if (path.includes("..") || path.includes("\u0000")) {
        return {
          isError: true,
          content: [{ type: "text", text: "Path escapes workspace boundary" }],
        };
      }
      const text = MOCK_FILES[path];
      if (!text) {
        return {
          isError: true,
          content: [{ type: "text", text: `File not found: ${path}` }],
        };
      }
      const lines = maxLines ? text.split("\n").slice(0, maxLines).join("\n") : text;
      return { content: [{ type: "text", text: lines }] };
    },
    list_directory: ({ path }) => {
      if (path.includes("..")) {
        return { isError: true, content: [{ type: "text", text: "Invalid directory path" }] };
      }
      const entries = Object.keys(MOCK_FILES);
      return { content: [{ type: "text", text: JSON.stringify({ path, entries }) }] };
    },
    search_code: ({ query, limit = 10 }) => {
      const matches = Object.entries(MOCK_FILES)
        .filter(([, content]) => content.toLowerCase().includes(query.toLowerCase()))
        .slice(0, limit)
        .map(([file]) => ({ file, query }));
      return { content: [{ type: "text", text: JSON.stringify({ query, matches }) }] };
    },
    get_git_status: ({ includeUntracked = false }) => ({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            branch: "main",
            clean: true,
            includeUntracked,
            modified: [],
          }),
        },
      ],
    }),
    create_issue: ({ title, body, state = "open" }) => ({
      content: [
        {
          type: "text",
          text: JSON.stringify({ id: 42, title, state, bodyLength: body.length }),
        },
      ],
    }),
  },
});
