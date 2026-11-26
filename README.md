# MCP Config & Secret Inspector for VS Code

Open Model Context Protocol configuration files in the editor. Raw `.mcp.json`, `mcp.json` and `claude_desktop_config.json` files mix local commands, remote URLs, arguments and API tokens inside nested JSON objects. Checking those files as plain text makes it easy to miss a leaked token, a duplicate server name or an unencrypted endpoint. This extension parses MCP configurations locally with plain JavaScript, without an external binary or data upload.

![MCP Config & Secret Inspector showing server inventory table, masked environment variables and security validation findings](images/screenshot.png)

## What it opens

- Project and user MCP configs (`.mcp.json`, `mcp.json`, `*.mcp.json`) using `mcpServers` or `servers`.
- Claude Desktop configuration files (`claude_desktop_config.json`).
- Nothing to install, nothing uploaded.

## The free part

- Server inventory table: lists every configured server with name, transport (`stdio`, `sse`, `http`), command or URL, argument count, environment variable count and risk badge.
- Environment & Secrets tab: displays every environment variable and HTTP header masked by default, with a toolbar toggle to reveal values locally, and flags hardcoded tokens such as `sk-`, `ghp_`, `rk_live_` and `Bearer`.
- Validation Findings tab: reports missing commands, duplicate server names in raw JSON, unencrypted `http://` remote URLs, plaintext secrets and shell-injection patterns in arguments.
- Search and filter: filter servers by text, transport type or risk status offline.

## The Pro tools, with 1 free try

Pro adds the audit, comparison and export steps: run an offline Markdown security and secret-leak audit across one file or a workspace folder, compare two MCP configuration files such as Cursor `mcp.json` and `claude_desktop_config.json` in Markdown, or export a non-destructive redacted `mcp.sanitized.json`, Markdown server documentation and CSV inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not raw JSON

MCP configuration files hold API keys, database URLs and local shell commands, so pasting them into a web validator is a security risk. Reading raw JSON in a text editor also hides duplicate keys that `JSON.parse` drops silently. A local server table with default secret masking and static risk checks shows every server on one screen, offline.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-mcp-inspector/](https://vscode.zovo.one/extensions/zovo-mcp-inspector/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
