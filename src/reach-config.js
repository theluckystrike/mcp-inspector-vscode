'use strict';
module.exports = {
  prefix: 'zovoMcp',
  triesKey: 'zovoMcp.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit MCP configs for secrets and security risks', command: 'zovoMcp.auditSecurity' },
    { id: 'diffConfigs', title: 'Compare two MCP configuration files', command: 'zovoMcp.diffConfigs' },
    { id: 'exportSanitized', title: 'Export sanitized MCP config, Markdown docs and CSV', command: 'zovoMcp.exportSanitized' },
  ],
};
