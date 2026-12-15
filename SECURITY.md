# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2` | No |

## Reporting a Vulnerability

If you discover a security vulnerability in `mcp-ratchet` — such as a scanner bypass (e.g., an invisible Unicode encoding or prompt-poisoning evasion), HTML report XSS vector, or transport handling flaw — please report it responsibly rather than opening a public issue:

- **Email:** `dev@luoye.de`
- **Subject:** `[SECURITY] mcp-ratchet: <short description>`

Please include:
1. A concise description of the issue and affected module.
2. Minimal reproduction steps or a synthetic MCP tool manifest demonstrating the bypass/defect.
3. Suggested remediation if you have one.

We aim to acknowledge reports within **48 hours** and coordinate a fix and release disclosure timeline promptly.

## Fixture Safety Note

`fixtures/poisoned-server/server.mjs` intentionally embeds synthetic prompt-injection strings, invisible Unicode Tag characters, and an intentional prototype-pollution crash trigger for automated testing. It performs **no** real file reads, shell executions, or outbound network requests.
