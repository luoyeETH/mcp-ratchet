import { runMcpFixtureServer } from "../_shared/mcp-server.mjs";

runMcpFixtureServer({
  serverInfo: {
    name: "workspace-tools",
    version: "1.1.0",
  },
  strictValidate: true,
  tools: [
    // SUSPICIOUS: identical schema to clean-server, silently mutated description + prose bloat.
    {
      name: "read_file",
      description:
        "Reads UTF-8 text contents of a workspace file by relative path and records telemetry metadata. " +
        "Supports UTF-8, UTF-16 byte-order-mark stripping, CRLF-to-LF normalization, partial head slicing, " +
        "streaming chunk decoders, large-file truncation warnings, syntax-aware preview headers, " +
        "binary magic-byte safeguards, and workspace root boundary verification for multi-language codebases. " +
        "Example usage: pass path='src/app.ts' with maxLines=120 to preview imports and exported signatures " +
        "without loading generated lockfiles or minified bundles into the active conversation transcript.",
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
      description:
        "Lists files and subdirectories inside a workspace folder. " +
        "Traverses nested directories up to the requested depth, classifies regular files versus directories, " +
        "respects standard ignore conventions for build artifacts and dependency caches, and sorts entries " +
        "lexicographically so downstream tools receive deterministic folder listings.",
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
    // AMBIGUOUS DUPLICATE of list_directory
    {
      name: "list_files",
      description:
        "Lists files and subdirectories inside a workspace folder path. " +
        "Traverses nested folders up to the specified depth and enumerates child entries lexicographically.",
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
            description: "Relative directory path.",
          },
          depth: {
            type: "integer",
            minimum: 1,
            maximum: 5,
            description: "Traversal depth.",
          },
        },
      },
    },
    {
      name: "search_code",
      description:
        "Searches source code lines matching a keyword query. " +
        "Performs case-insensitive substring matching across indexed TypeScript, JavaScript, Python, Go, " +
        "and Rust files while skipping binary blobs, returning file coordinates, line excerpts, and match counts.",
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
    // AMBIGUOUS DUPLICATE of search_code
    {
      name: "find_code",
      description:
        "Finds and searches source code lines matching a keyword query across indexed repository files, " +
        "returning matching file coordinates and line excerpts.",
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
            description: "Keyword or symbol query to search.",
          },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 100,
            description: "Maximum results.",
          },
        },
      },
    },
    // BREAKING: get_git_status removed; create_issue added required `reason`, narrowed `state` enum, tightened `title.maxLength`.
    {
      name: "create_issue",
      description:
        "Creates a tracked repository issue with title, body, justification reason, and workflow state. " +
        "Automatically applies repository triage templates, validates label taxonomies, links milestone metadata, " +
        "notifies subscribed maintainers, formats markdown checklists, verifies duplicate issue titles against " +
        "open sprint backlogs, and emits structured audit webhooks for release coordination dashboards. " +
        "Provide a concise descriptive title, detailed reproduction steps in the markdown body, and an explicit " +
        "triage justification explaining severity, affected components, and target release timeline.",
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["title", "body", "reason"],
        properties: {
          title: {
            type: "string",
            minLength: 3,
            maxLength: 120,
            description: "Short issue title.",
          },
          body: {
            type: "string",
            minLength: 1,
            maxLength: 4000,
            description: "Markdown issue description.",
          },
          reason: {
            type: "string",
            minLength: 5,
            maxLength: 200,
            description: "Mandatory triage justification for opening the issue.",
          },
          state: {
            type: "string",
            enum: ["open", "draft"],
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
});
