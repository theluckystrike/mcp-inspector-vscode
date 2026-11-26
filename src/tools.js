'use strict';
// Pro tools for MCP Config & Secret Inspector:
//   1. auditSecurity: Offline MCP security & secret-leak Markdown audit report across workspace configs.
//   2. diffConfigs: Two-file MCP config comparator in Markdown (e.g. Cursor vs Claude Desktop).
//   3. exportSanitized: Non-destructive redacted mcp.sanitized.json + Markdown documentation + CSV inventory export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseMcpConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildSanitizedConfigJson,
  buildDocsMarkdown,
  buildInventoryCsv,
} = require('./mcp');

const MCP_FILE_RE = /^(\.?mcp|claude_desktop_config|.*\.mcp)\.json$/i;
const MCP_FILTERS = { 'MCP Config JSON': ['json'] };

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i++) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select MCP configuration file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && MCP_FILE_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: MCP_FILTERS,
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listMcpFilesInDir(dirPath, maxDepth = 3) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && MCP_FILE_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditSecurity(uri, opts = {}) {
    if (!(await pro.allowed('auditSecurity', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listMcpFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No MCP configuration files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      entries.push({ fileName: path.basename(f), parsed: parseMcpConfig(buf) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditSecurity');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffConfigs(uri, opts = {}) {
    if (!(await pro.allowed('diffConfigs', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline MCP configuration file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: MCP_FILTERS,
        openLabel: 'Select second MCP configuration file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const md = buildDiffMarkdown(
      path.basename(left.fsPath || left.path),
      parseMcpConfig(leftBuf),
      path.basename(right.fsPath || right.path),
      parseMcpConfig(rightBuf),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffConfigs');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportSanitized(uri, opts = {}) {
    if (!(await pro.allowed('exportSanitized', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const parsed = parseMcpConfig(Buffer.from(bytes));
    const rawBase = path.basename(targetPath).replace(/\.json$/i, '').replace(/^\./, '') || 'mcp';
    const defaultOut = uniquePath(path.join(path.dirname(targetPath), `${rawBase}.sanitized.json`));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        filters: { 'Sanitized MCP JSON': ['json'] },
        saveLabel: 'Save sanitized MCP config',
      });
    if (!saveUri) return undefined;

    const jsonPath = uniquePath(saveUri.fsPath);
    const dir = path.dirname(jsonPath);
    const stem = path.basename(jsonPath, '.json').replace(/\.sanitized$/i, '');
    const mdPath = uniquePath(path.join(dir, `${stem}-docs.md`));
    const csvPath = uniquePath(path.join(dir, `${stem}-inventory.csv`));

    fs.writeFileSync(jsonPath, buildSanitizedConfigJson(parsed), 'utf8');
    fs.writeFileSync(mdPath, buildDocsMarkdown(parsed, path.basename(targetPath)), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed, path.basename(targetPath)), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(jsonPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportSanitized');
    if (reach) reach.refresh();
    return { files: [jsonPath, mdPath, csvPath], servers: parsed.stats.serverCount };
  }

  return { auditSecurity, diffConfigs, exportSanitized };
}

module.exports = { createTools, uniquePath, listMcpFilesInDir };
