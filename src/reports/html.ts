import type { Finding, ScanResult } from '../types.js';
import { VERSION } from '../version.js';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function findingRow(item: Finding): string {
  return `<tr>
      <td><span class="severity ${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
      <td><strong>${escapeHtml(item.title)}</strong><br><span class="muted">${escapeHtml(item.ruleId)}</span></td>
      <td>${escapeHtml(item.surface)}</td>
      <td>${escapeHtml(item.path)}:${item.line}</td>
      <td>${escapeHtml(item.detail)}</td>
      <td><code>${escapeHtml(item.evidence)}</code></td>
      <td>${escapeHtml(item.suggestion)}</td>
    </tr>`;
}

export function renderHtml(result: ScanResult): string {
  const scoreCards = result.score.categories
    .map(
      (category) => `<div class="card">
        <span class="label">${escapeHtml(category.category)}</span>
        <strong>${category.score}</strong>
        <span class="muted">-${category.deductions}</span>
      </div>`
    )
    .join('\n      ');

  const rows = result.findings.map(findingRow).join('\n      ');
  const fileRows = result.files
    .map(
      (file) => `<tr><td>${escapeHtml(file.surface)}</td><td>${escapeHtml(file.path)}</td><td>${file.lines}</td><td>${file.bytes}</td></tr>`
    )
    .join('\n      ');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AgentGuard report</title>
  <style>
    :root { color-scheme: dark; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    body { margin: 0; background: #0b1020; color: #e8edf7; }
    main { max-width: 1280px; margin: 0 auto; padding: 32px 20px 64px; }
    h1 { margin: 0 0 4px; font-size: 24px; }
    h2 { margin-top: 36px; font-size: 16px; text-transform: uppercase; letter-spacing: .08em; color: #9aa7c2; }
    .muted { color: #8c97ad; }
    .meta { color: #9aa7c2; margin-bottom: 24px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
    .card { background: #151d33; border: 1px solid #26324d; border-radius: 8px; padding: 14px; }
    .card strong { display: block; font-size: 26px; margin: 6px 0 2px; }
    .label { color: #9aa7c2; font-size: 12px; text-transform: uppercase; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; vertical-align: top; padding: 10px 8px; border-bottom: 1px solid #26324d; }
    th { color: #9aa7c2; font-weight: 600; }
    code { color: #ffd7de; }
    .severity { padding: 2px 6px; border-radius: 4px; font-size: 11px; text-transform: uppercase; }
    .severity.critical { background: #5a1d2b; color: #ffd7de; }
    .severity.high { background: #6e2418; color: #ffd7c7; }
    .severity.medium { background: #5a4412; color: #ffe9b0; }
    .severity.low, .severity.info { background: #133f52; color: #cdf3ff; }
  </style>
</head>
<body>
  <main>
    <h1>AgentGuard report</h1>
    <div class="meta">v${VERSION} · ${escapeHtml(result.root)} · generated ${escapeHtml(result.generatedAt)}</div>

    <h2>Summary</h2>
    <div class="grid">
      <div class="card"><span class="label">Files</span><strong>${result.stats.files}</strong><span class="muted">scanned</span></div>
      <div class="card"><span class="label">MCP servers</span><strong>${result.stats.mcpServers}</strong><span class="muted">${result.stats.hooks} hooks</span></div>
      <div class="card"><span class="label">Critical</span><strong>${result.counts.critical}</strong><span class="muted">${result.counts.high} high</span></div>
      <div class="card"><span class="label">Risk</span><strong>${escapeHtml(result.score.grade)}</strong><span class="muted">${result.score.overall}/100</span></div>
      ${scoreCards}
    </div>

    <h2>Findings</h2>
    <table>
      <thead><tr><th>Level</th><th>Finding</th><th>Surface</th><th>Location</th><th>Detail</th><th>Evidence</th><th>Fix</th></tr></thead>
      <tbody>
      ${rows || '<tr><td colspan="7">No findings.</td></tr>'}
      </tbody>
    </table>

    <h2>Files</h2>
    <table>
      <thead><tr><th>Surface</th><th>Path</th><th>Lines</th><th>Bytes</th></tr></thead>
      <tbody>
      ${fileRows || '<tr><td colspan="4">No supported agent files found.</td></tr>'}
      </tbody>
    </table>
  </main>
</body>
</html>`;
}
