# Changelog

## 0.1.0

- First release: `.mcp.json`, `mcp.json` and `claude_desktop_config.json` files in a read-only visual inspector, parsed locally with plain JavaScript.
- Server inventory table (server name, transport stdio/SSE/HTTP, command or URL, args count, env vars masked by default), Environment & Secrets tab with hardcoded key detection (`sk-`, `ghp_`, `rk_live_`, `Bearer`), and Validation Findings tab (missing command, duplicate server names, unencrypted `http://` URLs, plaintext secrets, shell-injection patterns).
- Zovo Pro tools with 1 free try each: offline MCP security and secret-leak Markdown audit report, two-file MCP config Markdown diff, and non-destructive redacted `mcp.sanitized.json`, Markdown docs and CSV export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
