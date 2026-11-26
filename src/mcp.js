'use strict';
// Offline parser, validator, secret detector and exporter for MCP config files
// (.mcp.json, mcp.json, claude_desktop_config.json, *.mcp.json). Plain JS, zero network.

const MASK_LABEL = '[MASKED]';

const SECRET_KEY_RE = /(api[_-]?key|secret|token|password|passwd|pwd|auth|authorization|credential|private[_-]?key|cookie|bearer|access[_-]?key|client[_-]?secret|dsn|connection[_-]?string)/i;

const PLACEHOLDER_RE = /^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGEME|REDACTED|\[MASKED\]|\*{3,})$/i;

const SECRET_PATTERNS = [
  { name: 'Anthropic API key (sk-ant-)', re: /\bsk-ant-[A-Za-z0-9_-]{8,}/ },
  { name: 'API key (sk-)', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{12,}/ },
  { name: 'GitHub token (ghp_/github_pat_)', re: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{10,}|\bgithub_pat_[A-Za-z0-9_]{12,}/ },
  { name: 'Live secret key (rk_live_/sk_live_)', re: /\b(?:rk|sk)_live_[A-Za-z0-9]{8,}/ },
  { name: 'Bearer token', re: /\bBearer\s+(?!\$\{)(?!\$)[A-Za-z0-9._~+/=-]{8,}/i },
  { name: 'AWS access key (AKIA)', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'Slack token (xox)', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { name: 'Google API key (AIza)', re: /\bAIza[0-9A-Za-z_-]{20,}/ },
  { name: 'Embedded database password', re: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^/\s:@]*:[^/\s@]+@/i },
];

const SHELL_BIN_RE = /^(?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|dash|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i;
const SHELL_META_RE = /(?:&&|\|\||;|\||`|\$\(|\beval\s)/;
const BROAD_PATH_RE = /^(?:\/|~|\/Users\/?|\$HOME|C:\\?)$/i;

function isPlaceholder(val) {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^\$\{env:[^}]+\}$/i.test(trimmed) || /^\$\{input:[^}]+\}$/i.test(trimmed)) return true;
  return false;
}

function detectSecret(key, value) {
  const str = value == null ? '' : String(value);
  if (!str.trim() || isPlaceholder(str)) return { isSecret: false, reason: '' };
  for (const pat of SECRET_PATTERNS) {
    if (pat.re.test(str)) return { isSecret: true, reason: pat.name };
  }
  if (key && SECRET_KEY_RE.test(String(key))) {
    return { isSecret: true, reason: `Sensitive key name (${key})` };
  }
  return { isSecret: false, reason: '' };
}

function maskValue(val) {
  const str = val == null ? '' : String(val);
  if (!str) return '';
  if (isPlaceholder(str)) return str;
  if (str.length <= 6) return MASK_LABEL;
  return `${str.slice(0, 3)}***${MASK_LABEL}`;
}

function findDuplicateServerKeys(rawText) {
  // Lightweight JSON lexical scan for duplicate keys inside top-level "mcpServers" or "servers".
  const duplicates = [];
  let i = 0;
  const len = rawText.length;

  function skipWs() {
    while (i < len && /\s/.test(rawText[i])) i += 1;
  }

  function readString() {
    if (rawText[i] !== '"') return null;
    i += 1;
    let out = '';
    while (i < len) {
      const ch = rawText[i];
      if (ch === '\\') {
        out += rawText.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        return out;
      }
      out += ch;
      i += 1;
    }
    return out;
  }

  function skipValue() {
    skipWs();
    if (i >= len) return;
    const ch = rawText[i];
    if (ch === '"') { readString(); return; }
    if (ch === '{') {
      i += 1;
      let depth = 1;
      while (i < len && depth > 0) {
        if (rawText[i] === '"') { readString(); continue; }
        if (rawText[i] === '{') depth += 1;
        else if (rawText[i] === '}') depth -= 1;
        i += 1;
      }
      return;
    }
    if (ch === '[') {
      i += 1;
      let depth = 1;
      while (i < len && depth > 0) {
        if (rawText[i] === '"') { readString(); continue; }
        if (rawText[i] === '[') depth += 1;
        else if (rawText[i] === ']') depth -= 1;
        i += 1;
      }
      return;
    }
    while (i < len && !/[,}\]\s]/.test(rawText[i])) i += 1;
  }

  function scanObjectForDuplicates() {
    skipWs();
    if (rawText[i] !== '{') { skipValue(); return; }
    i += 1;
    const seen = new Map();
    while (i < len) {
      skipWs();
      if (rawText[i] === '}') { i += 1; break; }
      const key = readString();
      if (key === null) break;
      const count = (seen.get(key) || 0) + 1;
      seen.set(key, count);
      if (count === 2) duplicates.push(key);
      skipWs();
      if (rawText[i] === ':') i += 1;
      skipValue();
      skipWs();
      if (rawText[i] === ',') i += 1;
    }
  }

  skipWs();
  if (rawText[i] !== '{') return duplicates;
  i += 1;
  while (i < len) {
    skipWs();
    if (rawText[i] === '}') break;
    const topKey = readString();
    if (topKey === null) break;
    skipWs();
    if (rawText[i] === ':') i += 1;
    skipWs();
    if ((topKey === 'mcpServers' || topKey === 'servers') && rawText[i] === '{') {
      scanObjectForDuplicates();
    } else {
      skipValue();
    }
    skipWs();
    if (rawText[i] === ',') i += 1;
  }
  return duplicates;
}

function inferTransport(cfg) {
  const rawType = typeof cfg.type === 'string' ? cfg.type.trim().toLowerCase()
    : (typeof cfg.transport === 'string' ? cfg.transport.trim().toLowerCase() : '');
  const url = typeof cfg.url === 'string' ? cfg.url.trim()
    : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl.trim() : '');
  const cmd = typeof cfg.command === 'string' ? cfg.command.trim() : '';

  if (rawType === 'stdio') return 'stdio';
  if (rawType === 'sse') return 'sse';
  if (rawType === 'http' || rawType === 'streamable-http' || rawType === 'streamablehttp') return 'http';
  if (url) return /\/sse(?:$|\?|#)/i.test(url) ? 'sse' : 'http';
  if (cmd) return 'stdio';
  return 'unknown';
}

function isLocalhostUrl(url) {
  return /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(url);
}

function parseMcpConfig(input) {
  const rawText = Buffer.isBuffer(input) ? input.toString('utf8') : String(input == null ? '' : input);
  if (!rawText.trim()) throw new Error('This MCP configuration file is empty.');

  let data;
  try {
    data = JSON.parse(rawText);
  } catch (e) {
    throw new Error(`Invalid JSON in MCP configuration file: ${e.message}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('MCP configuration root must be a JSON object.');
  }

  let rootKey = '';
  let serversObj = null;
  if (data.mcpServers && typeof data.mcpServers === 'object' && !Array.isArray(data.mcpServers)) {
    rootKey = 'mcpServers';
    serversObj = data.mcpServers;
  } else if (data.servers && typeof data.servers === 'object' && !Array.isArray(data.servers)) {
    rootKey = 'servers';
    serversObj = data.servers;
  } else {
    throw new Error('Unrecognized MCP configuration: expected a top-level "mcpServers" or "servers" object.');
  }

  const format = rootKey === 'servers' ? 'vscode-mcp' : 'mcp-servers';
  const duplicateNames = findDuplicateServerKeys(rawText);
  const findings = [];
  const envEntries = [];
  const servers = [];
  const transportCounts = {};

  for (const dup of duplicateNames) {
    findings.push({
      severity: 'error',
      category: 'Duplicate Server',
      server: dup,
      finding: `Server "${dup}" appears more than once in ${rootKey}; JSON.parse silently overwrites earlier definitions.`,
    });
  }

  const names = Object.keys(serversObj);
  names.forEach((name, idx) => {
    const rawCfg = serversObj[name];
    const cfg = rawCfg && typeof rawCfg === 'object' && !Array.isArray(rawCfg) ? rawCfg : {};
    const transport = inferTransport(cfg);
    transportCounts[transport] = (transportCounts[transport] || 0) + 1;

    const command = typeof cfg.command === 'string' ? cfg.command.trim() : '';
    const url = typeof cfg.url === 'string' ? cfg.url.trim()
      : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl.trim() : '');
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
    const disabled = Boolean(cfg.disabled);
    const cwd = typeof cfg.cwd === 'string' ? cfg.cwd : '';
    const envObj = cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env) ? cfg.env : {};
    const headersObj = cfg.headers && typeof cfg.headers === 'object' && !Array.isArray(cfg.headers) ? cfg.headers : {};

    const serverFindings = [];
    const addFinding = (severity, category, finding) => {
      const f = { severity, category, server: name, finding };
      findings.push(f);
      serverFindings.push(f);
    };

    if (duplicateNames.includes(name)) {
      serverFindings.push({
        severity: 'error',
        category: 'Duplicate Server',
        server: name,
        finding: `Duplicate server key "${name}" in ${rootKey}.`,
      });
    }

    if (!rawCfg || typeof rawCfg !== 'object' || Array.isArray(rawCfg)) {
      addFinding('error', 'Invalid Definition', `Server "${name}" configuration must be a JSON object.`);
    }

    // Missing command or URL checks
    if (transport === 'stdio' || transport === 'unknown') {
      if (!command && !url) {
        addFinding('error', 'Missing Command', `Server "${name}" has no "command" or "url" defined.`);
      }
    }
    if (transport === 'sse' || transport === 'http') {
      if (!url) {
        addFinding('error', 'Invalid URL', `Remote ${transport} server "${name}" is missing a "url".`);
      } else if (!/^https?:\/\//i.test(url)) {
        addFinding('error', 'Invalid URL', `Server "${name}" URL "${url}" does not start with http:// or https://.`);
      } else if (/^http:\/\//i.test(url)) {
        if (isLocalhostUrl(url)) {
          addFinding('warning', 'Unencrypted HTTP', `Local URL "${url}" uses plain HTTP without TLS.`);
        } else {
          addFinding('error', 'Unencrypted HTTP', `Remote URL "${url}" uses unencrypted http:// instead of https://.`);
        }
      }
    }

    // Shell-injection checks on command & args
    if (command && SHELL_BIN_RE.test(command)) {
      if (args.some((a) => /^(-c|\/c|-Command)$/i.test(a.trim()))) {
        addFinding('error', 'Shell Injection', `Server "${name}" invokes a shell interpreter (${command} -c); avoid shell wrappers when launching MCP servers.`);
      }
    }
    if (command && SHELL_META_RE.test(command)) {
      addFinding('error', 'Shell Injection', `Command "${command}" contains shell metacharacters.`);
    }
    for (const arg of args) {
      if (SHELL_META_RE.test(arg)) {
        addFinding('error', 'Shell Injection', `Argument "${arg}" contains shell-injection metacharacters (;, &&, ||, |, backtick or $()).`);
      }
      if (BROAD_PATH_RE.test(arg.trim())) {
        addFinding('warning', 'Broad Filesystem Access', `Argument "${arg}" exposes a broad root or home directory to this MCP server.`);
      }
      const argSec = detectSecret('arg', arg);
      if (argSec.isSecret) {
        addFinding('error', 'Plaintext Secret', `Hardcoded secret in CLI argument (${argSec.reason}).`);
      }
    }

    // Unpinned npx -y warning
    if (command === 'npx' && args.includes('-y')) {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      if (pkgArg && !/@\d+\.\d+/.test(pkgArg)) {
        addFinding('warning', 'Unpinned Package', `Uses "npx -y ${pkgArg}" without a pinned version; pin an exact version for reproducible runs.`);
      }
    }

    // Env vars & headers scanning + masking
    const maskedEnv = {};
    const maskedHeaders = {};
    let secretCount = 0;

    for (const [k, v] of Object.entries(envObj)) {
      const valStr = v == null ? '' : String(v);
      const det = detectSecret(k, valStr);
      if (det.isSecret) {
        secretCount += 1;
        addFinding('error', 'Plaintext Secret', `Environment variable "${k}" contains a hardcoded secret (${det.reason}). Use \${env:${k}} instead.`);
      }
      maskedEnv[k] = maskValue(valStr);
      envEntries.push({
        server: name,
        key: k,
        source: 'env',
        value: valStr,
        maskedValue: maskedEnv[k],
        isSecret: det.isSecret,
        reason: det.reason,
      });
    }

    for (const [k, v] of Object.entries(headersObj)) {
      const valStr = v == null ? '' : String(v);
      const det = detectSecret(k, valStr);
      if (det.isSecret) {
        secretCount += 1;
        addFinding('error', 'Plaintext Secret', `HTTP header "${k}" contains a hardcoded secret (${det.reason}).`);
      }
      maskedHeaders[k] = maskValue(valStr);
      envEntries.push({
        server: name,
        key: k,
        source: 'header',
        value: valStr,
        maskedValue: maskedHeaders[k],
        isSecret: det.isSecret,
        reason: det.reason,
      });
    }

    const maskedArgs = args.map((a) => (detectSecret('arg', a).isSecret ? MASK_LABEL : a));
    const errorCount = serverFindings.filter((f) => f.severity === 'error').length;
    const warningCount = serverFindings.filter((f) => f.severity === 'warning').length;

    servers.push({
      index: idx + 1,
      name,
      transport,
      command,
      url,
      target: command || url || '(missing)',
      args,
      maskedArgs,
      argsCount: args.length,
      cwd,
      disabled,
      env: envObj,
      maskedEnv,
      envCount: Object.keys(envObj).length,
      headers: headersObj,
      maskedHeaders,
      headerCount: Object.keys(headersObj).length,
      secretCount,
      hasSecrets: secretCount > 0,
      errorCount,
      warningCount,
      riskStatus: errorCount > 0 ? 'error' : (warningCount > 0 ? 'warning' : 'ok'),
      findings: serverFindings,
    });
  });

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const secretFindingCount = envEntries.filter((e) => e.isSecret).length;

  return {
    format,
    rootKey,
    rawObject: data,
    servers,
    envEntries,
    findings,
    duplicateNames,
    transportCounts,
    stats: {
      serverCount: servers.length,
      envCount: envEntries.length,
      secretCount: secretFindingCount,
      duplicateCount: duplicateNames.length,
      errorCount,
      warningCount,
      disabledCount: servers.filter((s) => s.disabled).length,
    },
  };
}

function csvCell(v) {
  const s = v == null ? '' : String(v);
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function buildInventoryCsv(parsed, fileName = 'mcp.json') {
  const header = ['file', 'server', 'transport', 'command_or_url', 'args_count', 'env_count', 'header_count', 'hardcoded_secrets', 'disabled', 'risk_status'];
  const lines = [header.join(',')];
  for (const s of parsed.servers) {
    lines.push([
      fileName,
      s.name,
      s.transport,
      s.target,
      s.argsCount,
      s.envCount,
      s.headerCount,
      s.secretCount,
      s.disabled ? 'true' : 'false',
      s.riskStatus,
    ].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildSanitizedConfigJson(parsed) {
  const clone = JSON.parse(JSON.stringify(parsed.rawObject));
  const container = clone[parsed.rootKey];
  if (container && typeof container === 'object') {
    for (const s of parsed.servers) {
      const cfg = container[s.name];
      if (!cfg || typeof cfg !== 'object') continue;
      if (cfg.env && typeof cfg.env === 'object') {
        for (const [k, v] of Object.entries(cfg.env)) {
          if (detectSecret(k, v).isSecret) {
            cfg.env[k] = `\${env:${k}}`;
          }
        }
      }
      if (cfg.headers && typeof cfg.headers === 'object') {
        for (const [k, v] of Object.entries(cfg.headers)) {
          if (detectSecret(k, v).isSecret) {
            const envName = `${s.name}_${k}`.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
            cfg.headers[k] = /^Bearer\s+/i.test(String(v)) ? `Bearer \${env:${envName}}` : `\${env:${envName}}`;
          }
        }
      }
      if (Array.isArray(cfg.args)) {
        cfg.args = cfg.args.map((a) => (detectSecret('arg', a).isSecret ? '${env:MCP_SECRET_ARG}' : a));
      }
    }
  }
  return JSON.stringify(clone, null, 2) + '\n';
}

function buildDocsMarkdown(parsed, fileName = 'mcp.json') {
  const lines = [
    `# MCP Server Documentation: ${fileName}`,
    '',
    `- **Config root**: \`${parsed.rootKey}\``,
    `- **Servers**: ${parsed.stats.serverCount}`,
    `- **Environment & Header Keys**: ${parsed.stats.envCount}`,
    `- **Hardcoded Secrets Flagged**: ${parsed.stats.secretCount}`,
    '',
    '## Server Inventory',
    '',
    '| Server | Transport | Command / URL | Args | Env Vars | Status |',
    '| --- | --- | --- | ---: | ---: | --- |',
  ];
  for (const s of parsed.servers) {
    lines.push(`| \`${s.name}\` | ${s.transport} | \`${s.target}\` | ${s.argsCount} | ${s.envCount} | ${s.disabled ? 'disabled' : s.riskStatus} |`);
  }
  lines.push('', '## Required Environment Variables', '');
  if (!parsed.envEntries.length) {
    lines.push('No environment variables or HTTP headers are defined.');
  } else {
    lines.push('| Server | Source | Key | Secret Flag |');
    lines.push('| --- | --- | --- | --- |');
    for (const e of parsed.envEntries) {
      lines.push(`| \`${e.server}\` | ${e.source} | \`${e.key}\` | ${e.isSecret ? 'Yes (redact)' : 'No'} |`);
    }
  }
  return lines.join('\n') + '\n';
}

function buildAuditMarkdown(entries) {
  const totalServers = entries.reduce((a, e) => a + e.parsed.stats.serverCount, 0);
  const totalErrors = entries.reduce((a, e) => a + e.parsed.stats.errorCount, 0);
  const totalWarnings = entries.reduce((a, e) => a + e.parsed.stats.warningCount, 0);
  const totalSecrets = entries.reduce((a, e) => a + e.parsed.stats.secretCount, 0);

  const lines = [
    '# MCP Security & Secret-Leak Audit Report',
    '',
    `Audited **${entries.length}** configuration file(s) offline. All secret values are masked in this report.`,
    '',
    '| Metric | Count |',
    '| --- | ---: |',
    `| Files scanned | ${entries.length} |`,
    `| Total MCP servers | ${totalServers} |`,
    `| Hardcoded secrets | ${totalSecrets} |`,
    `| Errors | ${totalErrors} |`,
    `| Warnings | ${totalWarnings} |`,
    '',
  ];

  for (const entry of entries) {
    const p = entry.parsed;
    lines.push(`## ${entry.fileName}`, '');
    lines.push(`- Root key: \`${p.rootKey}\` | Servers: ${p.stats.serverCount} | Errors: ${p.stats.errorCount} | Warnings: ${p.stats.warningCount}`, '');
    if (!p.findings.length) {
      lines.push('All security and configuration checks passed.', '');
      continue;
    }
    lines.push('| Severity | Category | Server | Finding |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of p.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.server}\` | ${f.finding.replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.servers.map((s) => [s.name, s]));
  const rightMap = new Map(rightParsed.servers.map((s) => [s.name, s]));

  const added = [];
  const removed = [];
  const modified = [];
  let unchanged = 0;

  for (const [name, rs] of rightMap.entries()) {
    if (!leftMap.has(name)) {
      added.push(rs);
    } else {
      const ls = leftMap.get(name);
      const changes = [];
      if (ls.transport !== rs.transport) changes.push(`transport: \`${ls.transport}\` -> \`${rs.transport}\``);
      if (ls.target !== rs.target) changes.push(`target: \`${ls.target}\` -> \`${rs.target}\``);
      if (JSON.stringify(ls.maskedArgs) !== JSON.stringify(rs.maskedArgs)) {
        changes.push(`args: ${ls.argsCount} -> ${rs.argsCount}`);
      }
      const lEnvKeys = Object.keys(ls.env).sort();
      const rEnvKeys = Object.keys(rs.env).sort();
      if (JSON.stringify(lEnvKeys) !== JSON.stringify(rEnvKeys)) {
        changes.push(`env keys: [${lEnvKeys.join(', ')}] -> [${rEnvKeys.join(', ')}]`);
      }
      if (ls.disabled !== rs.disabled) changes.push(`disabled: ${ls.disabled} -> ${rs.disabled}`);
      if (changes.length) modified.push({ name, changes });
      else unchanged += 1;
    }
  }
  for (const [name, ls] of leftMap.entries()) {
    if (!rightMap.has(name)) removed.push(ls);
  }

  const lines = [
    '# MCP Configuration Diff Report',
    '',
    `- **Baseline**: \`${leftName}\` (${leftParsed.stats.serverCount} servers)`,
    `- **Target**: \`${rightName}\` (${rightParsed.stats.serverCount} servers)`,
    `- **Summary**: ${added.length} added, ${removed.length} removed, ${modified.length} modified, ${unchanged} unchanged`,
    '',
  ];

  lines.push('## Added Servers', '');
  if (!added.length) lines.push('None.', '');
  else {
    for (const s of added) lines.push(`- \`${s.name}\` (${s.transport}): \`${s.target}\` (${s.argsCount} args, ${s.envCount} env vars)`);
    lines.push('');
  }

  lines.push('## Removed Servers', '');
  if (!removed.length) lines.push('None.', '');
  else {
    for (const s of removed) lines.push(`- \`${s.name}\` (${s.transport}): \`${s.target}\``);
    lines.push('');
  }

  lines.push('## Modified Servers', '');
  if (!modified.length) lines.push('None.', '');
  else {
    for (const m of modified) lines.push(`- \`${m.name}\`: ${m.changes.join('; ')}`);
    lines.push('');
  }

  return lines.join('\n');
}

module.exports = {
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
};
