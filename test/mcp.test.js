'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const {
  MASK_LABEL,
  isPlaceholder,
  detectSecret,
  maskValue,
  findDuplicateServerKeys,
  inferTransport,
  parseMcpConfig,
  buildInventoryCsv,
  buildSanitizedConfigJson,
  buildDocsMarkdown,
  buildAuditMarkdown,
  buildDiffMarkdown,
} = require('../src/mcp');
const { McpViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_MCP = path.join(__dirname, '..', 'samples', 'mcp.json');
const SAMPLE_CLAUDE = path.join(__dirname, '..', 'samples', 'claude_desktop_config.json');

describe('Secret detection and masking', () => {
  it('detects sk-, ghp_, rk_live_, Bearer, AKIA, xox and sensitive keys while ignoring placeholders', () => {
    assert.equal(detectSecret('OPENAI_API_KEY', 'sk-example0123456789abcdef').isSecret, true);
    assert.equal(detectSecret('TOKEN', 'ghp_exampleToken0123456789abc').isSecret, true);
    assert.equal(detectSecret('STRIPE', 'rk_live_exampleKey012345678').isSecret, true);
    assert.equal(detectSecret('Authorization', 'Bearer example_token_987654321').isSecret, true);
    assert.equal(detectSecret('AWS_ID', 'AKIAIOSFODNN7EXAMPLE').isSecret, true);
    assert.equal(detectSecret('SLACK', 'xoxb-1234567890-abcdef').isSecret, true);
    assert.equal(detectSecret('DB_PASSWORD', 'plaintext-pass-123').isSecret, true);

    assert.equal(isPlaceholder('${env:OPENAI_API_KEY}'), true);
    assert.equal(isPlaceholder('$GITHUB_TOKEN'), true);
    assert.equal(detectSecret('OPENAI_API_KEY', '${env:OPENAI_API_KEY}').isSecret, false);
    assert.equal(detectSecret('LOG_LEVEL', 'info').isSecret, false);
    assert.match(maskValue('sk-example0123456789abcdef'), /\[MASKED\]/);
    assert.equal(maskValue('${env:DOCS_MCP_TOKEN}'), '${env:DOCS_MCP_TOKEN}');
  });
});

describe('parseMcpConfig and validation findings', () => {
  it('parses sample mcp.json with transports, masked secrets and findings', () => {
    const parsed = parseMcpConfig(fs.readFileSync(SAMPLE_MCP));
    assert.equal(parsed.rootKey, 'mcpServers');
    assert.equal(parsed.stats.serverCount, 5);
    assert.equal(parsed.stats.secretCount, 4);

    const gh = parsed.servers.find((s) => s.name === 'github');
    assert.equal(gh.transport, 'stdio');
    assert.equal(gh.hasSecrets, true);
    assert.match(gh.maskedEnv.GITHUB_PERSONAL_ACCESS_TOKEN, /\[MASKED\]/);

    const remote = parsed.servers.find((s) => s.name === 'analytics-remote');
    assert.equal(remote.transport, 'sse');
    assert.ok(remote.findings.some((f) => f.category === 'Unencrypted HTTP' && f.severity === 'error'));
    assert.ok(remote.findings.some((f) => f.category === 'Plaintext Secret' && f.severity === 'error'));

    const docs = parsed.servers.find((s) => s.name === 'docs-secure');
    assert.equal(docs.transport, 'http');
    assert.equal(docs.riskStatus, 'ok');
    assert.equal(docs.hasSecrets, false);
  });

  it('detects duplicate server keys in raw JSON, missing command, shell injection and broad paths', () => {
    const raw = `{
      "mcpServers": {
        "dup": { "command": "node", "args": ["a.js"] },
        "dup": { "command": "node", "args": ["b.js"] },
        "broken": { "args": ["--help"] },
        "risky": { "command": "bash", "args": ["-c", "cat /etc/passwd; rm -rf /"] },
        "fs-root": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"] }
      }
    }`;
    const dups = findDuplicateServerKeys(raw);
    assert.deepEqual(dups, ['dup']);

    const parsed = parseMcpConfig(raw);
    assert.ok(parsed.findings.some((f) => f.category === 'Duplicate Server' && f.server === 'dup'));
    assert.ok(parsed.findings.some((f) => f.category === 'Missing Command' && f.server === 'broken'));
    assert.ok(parsed.findings.some((f) => f.category === 'Shell Injection' && f.server === 'risky'));
    assert.ok(parsed.findings.some((f) => f.category === 'Broad Filesystem Access' && f.server === 'fs-root'));
    assert.ok(parsed.findings.some((f) => f.category === 'Unpinned Package' && f.server === 'fs-root'));
  });

  it('supports VS Code "servers" root key and infers transports accurately', () => {
    const cfg = {
      servers: {
        local: { command: 'python3', args: ['server.py'] },
        stream: { url: 'https://api.example.com/mcp' },
      },
    };
    const parsed = parseMcpConfig(JSON.stringify(cfg));
    assert.equal(parsed.rootKey, 'servers');
    assert.equal(parsed.format, 'vscode-mcp');
    assert.equal(parsed.servers[0].transport, 'stdio');
    assert.equal(parsed.servers[1].transport, 'http');
    assert.equal(inferTransport({ type: 'streamable-http', url: 'https://x.test' }), 'http');
  });

  it('throws clear errors on empty, invalid JSON or missing mcpServers/servers', () => {
    assert.throws(() => parseMcpConfig(''), /empty/i);
    assert.throws(() => parseMcpConfig('{bad'), /Invalid JSON/i);
    assert.throws(() => parseMcpConfig('{}'), /Unrecognized MCP/i);
  });
});

describe('McpViewModel', () => {
  it('filters by text, transport and status, and toggles secret masking', () => {
    const parsed = parseMcpConfig(fs.readFileSync(SAMPLE_MCP));
    const vm = new McpViewModel(parsed, 'mcp.json', 1024, true);
    assert.equal(vm.totalCount(), 5);
    assert.equal(vm.count(), 5);

    const openaiRow = vm.rows(0, 10).find((r) => r.name === 'openai-tools');
    assert.match(vm.detail(openaiRow.index).env.OPENAI_API_KEY, /\[MASKED\]/);

    vm.setMaskSecrets(false);
    assert.equal(vm.detail(openaiRow.index).env.OPENAI_API_KEY, 'sk-example0123456789abcdef');

    assert.equal(vm.setFilter({ transport: 'sse' }), 1);
    assert.equal(vm.setFilter({ status: 'secrets' }), 3);
    assert.equal(vm.setFilter({ status: 'ok' }), 2);
    assert.equal(vm.setFilter({ text: 'filesystem' }), 1);
    assert.equal(vm.setFilter({}), 5);
  });
});

describe('Pro reports and sanitized exporters', () => {
  it('builds Markdown audit, two-file diff, sanitized JSON, Markdown docs and CSV without leaking secrets', () => {
    const left = parseMcpConfig(fs.readFileSync(SAMPLE_MCP));
    const right = parseMcpConfig(fs.readFileSync(SAMPLE_CLAUDE));

    const auditMd = buildAuditMarkdown([{ fileName: 'mcp.json', parsed: left }]);
    assert.match(auditMd, /MCP Security & Secret-Leak Audit Report/);
    assert.match(auditMd, /Plaintext Secret/);
    assert.match(auditMd, /Unencrypted HTTP/);
    assert.doesNotMatch(auditMd, /sk-example0123456789abcdef/);
    assert.doesNotMatch(auditMd, /ghp_exampleToken0123456789abc/);

    const diffMd = buildDiffMarkdown('mcp.json', left, 'claude_desktop_config.json', right);
    assert.match(diffMd, /MCP Configuration Diff Report/);
    assert.match(diffMd, /sqlite-local/);
    assert.match(diffMd, /Removed Servers/);
    assert.doesNotMatch(diffMd, /sk-example0123456789abcdef/);

    const sanitized = JSON.parse(buildSanitizedConfigJson(left));
    assert.equal(sanitized.mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN, '${env:GITHUB_PERSONAL_ACCESS_TOKEN}');
    assert.equal(sanitized.mcpServers['openai-tools'].env.OPENAI_API_KEY, '${env:OPENAI_API_KEY}');
    assert.equal(sanitized.mcpServers['openai-tools'].env.STRIPE_KEY, '${env:STRIPE_KEY}');
    assert.match(sanitized.mcpServers['analytics-remote'].headers.Authorization, /^Bearer \$\{env:/);
    assert.equal(sanitized.mcpServers.filesystem.env.LOG_LEVEL, 'info');

    const docsMd = buildDocsMarkdown(left, 'mcp.json');
    assert.match(docsMd, /MCP Server Documentation/);
    assert.doesNotMatch(docsMd, /sk-example0123456789abcdef/);

    const csv = buildInventoryCsv(left, 'mcp.json');
    assert.match(csv, /openai-tools,stdio/);
    assert.doesNotMatch(csv, /sk-example0123456789abcdef/);
  });
});

describe('Webview HTML and strict CSP', () => {
  it('includes nonce-based CSP and no unsafe-inline', () => {
    const policy = csp('vscode-resource:', 'nonce12345');
    assert.match(policy, /default-src 'none'/);
    assert.match(policy, /script-src 'nonce-nonce12345'/);
    assert.doesNotMatch(policy, /unsafe-inline/);

    const html = editorHtml({
      cspSource: 'vscode-resource:',
      script: 'vscode-resource:/viewer.js',
      styleUri: 'vscode-resource:/viewer.css',
      title: 'mcp.json',
      nonce: 'nonce12345',
      showSupportLinks: true,
    });
    assert.match(html, /Content-Security-Policy/);
    assert.match(html, /<script nonce="nonce12345" src="vscode-resource:\/viewer\.js"><\/script>/);
  });
});
