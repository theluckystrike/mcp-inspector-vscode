'use strict';
// View model for MCP Config & Secret Inspector: pagination, search/filter, env masking and findings.

class McpViewModel {
  constructor(parsed, name, fileSize, maskSecrets = true) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.maskSecrets = maskSecrets !== false;
    this.filter = { text: '', transport: '', status: '' };
    this.filtered = parsed.servers.slice();
  }

  summary() {
    const s = this.parsed.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      format: this.parsed.format,
      rootKey: this.parsed.rootKey,
      serverCount: s.serverCount,
      envCount: s.envCount,
      secretCount: s.secretCount,
      duplicateCount: s.duplicateCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      disabledCount: s.disabledCount,
      maskSecrets: this.maskSecrets,
      transports: Object.entries(this.parsed.transportCounts).sort((a, b) => b[1] - a[1]),
      envEntries: this.envEntries(),
      findings: this.parsed.findings.slice(0, 300),
    };
  }

  envEntries() {
    return this.parsed.envEntries.map((e) => ({
      server: e.server,
      key: e.key,
      source: e.source,
      isSecret: e.isSecret,
      reason: e.reason,
      value: this.maskSecrets ? e.maskedValue : e.value,
    }));
  }

  setMaskSecrets(flag) {
    this.maskSecrets = Boolean(flag);
    return this.maskSecrets;
  }

  totalCount() {
    return this.parsed.servers.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const transport = f && typeof f.transport === 'string' ? f.transport.trim() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, transport, status };
    this.filtered = this.parsed.servers.filter((s) => {
      if (transport && s.transport !== transport) return false;
      if (status === 'secrets' && !s.hasSecrets) return false;
      if (status === 'error' && s.riskStatus !== 'error') return false;
      if (status === 'warning' && s.riskStatus !== 'warning') return false;
      if (status === 'ok' && s.riskStatus !== 'ok') return false;
      if (text) {
        const hay = [
          s.name, s.transport, s.command, s.url, s.args.join(' '),
          Object.keys(s.env).join(' '), Object.keys(s.headers).join(' '),
        ].join(' ').toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((s) => ({
      index: s.index,
      name: s.name,
      transport: s.transport,
      target: s.target,
      argsCount: s.argsCount,
      envCount: s.envCount,
      headerCount: s.headerCount,
      secretCount: s.secretCount,
      hasSecrets: s.hasSecrets,
      disabled: s.disabled,
      riskStatus: s.riskStatus,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
    }));
  }

  detail(index) {
    const s = this.parsed.servers.find((x) => x.index === index) || this.parsed.servers[0] || null;
    if (!s) return null;
    return {
      index: s.index,
      name: s.name,
      transport: s.transport,
      command: s.command,
      url: s.url,
      cwd: s.cwd,
      disabled: s.disabled,
      args: this.maskSecrets ? s.maskedArgs : s.args,
      env: this.maskSecrets ? s.maskedEnv : s.env,
      headers: this.maskSecrets ? s.maskedHeaders : s.headers,
      secretCount: s.secretCount,
      riskStatus: s.riskStatus,
      findings: s.findings,
      masked: this.maskSecrets,
    };
  }
}

module.exports = { McpViewModel };
