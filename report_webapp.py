from __future__ import annotations

import argparse
import json
from pathlib import Path

import scan_report


SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def build_payload(input_dir: Path) -> dict[str, object]:
    result, markdown = scan_report.build_report(input_dir)
    severity_counts = {label: 0 for label in SEVERITY_ORDER}
    for finding in result.findings:
        severity_counts[finding.risk_label] = severity_counts.get(finding.risk_label, 0) + 1

    assets = []
    for asset_name in sorted(result.inventory):
        record = result.inventory[asset_name]
        assets.append(
            {
                "asset": record.asset,
                "services": sorted(record.services),
                "technologies": sorted(record.technologies),
                "titles": sorted(record.titles),
                "notable_paths": scan_report.curate_notable_paths(record.notable_paths),
                "notes": sorted(record.notes),
            }
        )

    findings = []
    for finding in result.findings:
        findings.append(
            {
                "title": finding.title,
                "asset": finding.asset,
                "location": finding.location,
                "risk_label": finding.risk_label,
                "risk_score": finding.risk_score,
                "confidence": round(finding.confidence, 2),
                "status": finding.status,
                "summary": finding.summary,
                "why_it_matters": finding.why_it_matters,
                "remediation": finding.remediation,
                "reported_by": sorted({source.tool for source in finding.sources}),
                "evidence": finding.evidence,
                "sources": [
                    {
                        "tool": source.tool,
                        "file_name": source.file_name,
                        "line_number": source.line_number,
                        "snippet": source.snippet,
                    }
                    for source in finding.sources
                ],
            }
        )

    return {
        "scan_folder": str(input_dir),
        "summary": {
            "assets": [asset["asset"] for asset in assets],
            "severity_counts": severity_counts,
            "total_findings": len([finding for finding in findings if finding["risk_score"] >= 1.0]),
            "top_findings": findings[:3],
        },
        "assets": assets,
        "findings": findings,
        "suppressed": result.suppressed,
        "markdown": markdown,
    }


def safe_json(value: dict[str, object]) -> str:
    return json.dumps(value, ensure_ascii=False).replace("</", "<\\/")


def build_dashboard_html(payload: dict[str, object]) -> str:
    data_json = safe_json(payload)
    template = '''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Security Report Dashboard</title>
  <style>
    :root {{
      --bg: #0a0a0a;
      --bg-secondary: #121212;
      --surface: #1a1a1a;
      --surface-hover: #222222;
      --border: #2a2a2a;
      --text-primary: #e6e6e6;
      --text-secondary: #a0a0a0;
      --text-muted: #6b6b6b;
      --critical: #ff3b3b;
      --high: #ff8c00;
      --medium: #ffd60a;
      --low: #3b82f6;
      --safe: #22c55e;
      --cyan: #00d4ff;
      --neon: #00ff9f;
      --purple: #a855f7;
      --node-host: #3b82f6;
      --node-service: #00d4ff;
      --node-vuln: #ff3b3b;
      --node-data: #ffd60a;
      --edge: #505050;
      --edge-active: #ff3b3b;
      --shadow-panel: 0 14px 36px rgba(0, 0, 0, 0.34);
      --shadow-soft: 0 10px 22px rgba(0, 0, 0, 0.22);
    }}

    * {{ box-sizing: border-box; }}

    html {{ scroll-behavior: smooth; }}

    body {{
      margin: 0;
      min-height: 100vh;
      background: var(--bg);
      color: var(--text-primary);
      font-family: "Bahnschrift", "Aptos", "Segoe UI", sans-serif;
      -webkit-font-smoothing: antialiased;
      text-rendering: optimizeLegibility;
    }}

    .page {{
      width: min(1280px, calc(100% - 32px));
      margin: 0 auto;
      padding: 24px 0 48px;
    }}

    h1, h2, h3 {{
      margin: 0;
      font-family: "Bahnschrift SemiBold", "Aptos Display", "Segoe UI Semibold", sans-serif;
      font-weight: 700;
      letter-spacing: -0.03em;
      color: var(--text-primary);
    }}

    h1 {{ font-size: clamp(2.15rem, 4vw, 3.8rem); }}
    h2 {{ font-size: clamp(1.2rem, 1.8vw, 1.75rem); }}
    h3 {{ font-size: 1.02rem; }}

    .mono {{
      font-family: "Cascadia Code", "Consolas", "SFMono-Regular", monospace;
      letter-spacing: -0.01em;
    }}

    .hero {{
      padding: 32px;
      border-radius: 28px;
      background: var(--bg-secondary);
      border: 1px solid var(--border);
      box-shadow: var(--shadow-panel), 0 0 0 1px rgba(0, 212, 255, 0.04);
    }}

    .lede {{
      margin-top: 14px;
      max-width: 72ch;
      color: var(--text-secondary);
      line-height: 1.7;
      font-size: 1rem;
    }}

    .hero-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 20px;
    }}

    .pill {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 9px 13px;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text-secondary);
      font-size: 0.92rem;
      box-shadow: var(--shadow-soft);
    }}

    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 14px;
      margin-top: 24px;
    }}

    .stat-card, .panel, .finding-card, .asset-card {{
      border-radius: 22px;
      border: 1px solid var(--border);
      background: var(--surface);
      box-shadow: var(--shadow-soft);
      transition: background-color 180ms ease, border-color 180ms ease, box-shadow 180ms ease, transform 180ms ease;
    }}

    .stat-card {{
      padding: 18px;
    }}

    .stat-card:hover,
    .panel:hover,
    .finding-card:hover,
    .asset-card:hover {{
      background: var(--surface-hover);
      border-color: rgba(0, 212, 255, 0.18);
    }}

    .stat-label {{
      color: var(--text-muted);
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.1em;
    }}

    .stat-value {{
      margin-top: 10px;
      font-size: 2rem;
      font-weight: 700;
      color: var(--text-primary);
    }}

    .control-strip {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 18px;
      margin-top: 22px;
      align-items: stretch;
    }}

    .control-strip > .panel {{
      display: flex;
      flex-direction: column;
      min-height: 390px;
      max-height: 390px;
      overflow: hidden;
    }}

    .panel {{
      padding: 22px;
    }}

    .panel-eyebrow {{
      margin-bottom: 8px;
      color: var(--cyan);
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
    }}

    .panel-copy {{
      margin-top: 8px;
      color: var(--text-secondary);
      line-height: 1.55;
      font-size: 0.95rem;
    }}

    .severity-stack {{
      display: grid;
      gap: 12px;
      margin-top: 16px;
    }}

    .severity-row {{
      display: grid;
      grid-template-columns: 88px 1fr auto;
      gap: 12px;
      align-items: center;
      font-size: 0.95rem;
      color: var(--text-secondary);
    }}

    .bar {{
      height: 11px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--bg-secondary);
      border: 1px solid rgba(255, 255, 255, 0.02);
    }}

    .bar > span {{
      display: block;
      height: 100%;
      border-radius: inherit;
    }}

    .filter-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 16px;
    }}

    button.filter {{
      border: 1px solid var(--border);
      background: var(--bg-secondary);
      color: var(--text-secondary);
      border-radius: 999px;
      padding: 10px 14px;
      cursor: pointer;
      font: inherit;
    }}

    button.filter:hover {{
      background: var(--surface-hover);
      color: var(--text-primary);
      box-shadow: 0 0 18px rgba(0, 212, 255, 0.08);
      transform: translateY(-1px);
    }}

    button.filter.active {{
      background: var(--cyan);
      border-color: rgba(0, 212, 255, 0.6);
      color: #061014;
      box-shadow: 0 0 20px rgba(0, 212, 255, 0.18);
    }}

    input.search {{
      width: 100%;
      margin-top: 14px;
      border-radius: 16px;
      border: 1px solid var(--border);
      padding: 13px 15px;
      background: var(--bg-secondary);
      color: var(--text-primary);
      font: inherit;
      outline: none;
    }}

    input.search::placeholder {{
      color: var(--text-muted);
    }}

    input.search:focus {{
      border-color: rgba(0, 212, 255, 0.48);
      box-shadow: 0 0 0 3px rgba(0, 212, 255, 0.12);
    }}

    .asset-grid {{
      display: grid;
      gap: 12px;
      margin-top: 16px;
      flex: 1 1 auto;
      min-height: 0;
      overflow: auto;
      padding-right: 6px;
      align-content: start;
      scrollbar-color: #343434 #121212;
    }}

    .asset-grid::-webkit-scrollbar {{
      width: 10px;
    }}

    .asset-grid::-webkit-scrollbar-thumb {{
      background: #343434;
      border-radius: 999px;
    }}

    .asset-grid::-webkit-scrollbar-track {{
      background: var(--bg-secondary);
      border-radius: 999px;
    }}

    .asset-card {{
      padding: 16px;
      display: grid;
      gap: 8px;
    }}

    .asset-card h3 {{
      color: var(--text-primary);
    }}

    .asset-card div {{
      color: var(--text-secondary);
      font-size: 0.92rem;
      line-height: 1.55;
    }}

    .asset-card strong {{
      color: var(--text-muted);
      font-weight: 600;
    }}

    .content-flow {{
      display: grid;
      gap: 18px;
      margin-top: 18px;
    }}

    .section-head {{
      display: flex;
      justify-content: space-between;
      align-items: end;
      gap: 14px;
      margin-bottom: 18px;
    }}

    .results-count {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 9px 14px;
      border-radius: 999px;
      background: var(--bg-secondary);
      border: 1px solid var(--border);
      color: var(--cyan);
      font-size: 0.92rem;
      font-weight: 700;
      white-space: nowrap;
      box-shadow: 0 0 16px rgba(0, 212, 255, 0.06);
    }}

    .finding-list {{
      display: grid;
      gap: 16px;
    }}

    .finding-card {{
      padding: 20px;
      opacity: 0;
      transform: translateY(8px);
      animation: rise 420ms ease forwards;
    }}

    .finding-card:hover {{
      transform: translateY(-2px);
      box-shadow: var(--shadow-panel);
    }}

    .finding-card.severity-critical {{
      border-color: rgba(255, 59, 59, 0.35);
      box-shadow: var(--shadow-soft), 0 0 22px rgba(255, 59, 59, 0.08);
    }}

    .finding-card.severity-high {{
      border-color: rgba(255, 140, 0, 0.26);
    }}

    .finding-card.severity-medium {{
      border-color: rgba(255, 214, 10, 0.2);
    }}

    .finding-card.severity-low {{
      border-color: rgba(59, 130, 246, 0.22);
    }}

    .finding-card.severity-info {{
      border-color: rgba(34, 197, 94, 0.2);
    }}

    @keyframes rise {{
      to {{
        transform: translateY(0);
        opacity: 1;
      }}
    }}

    .finding-top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 12px;
      align-items: start;
    }}

    .risk-badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 12px;
      border-radius: 999px;
      color: #050505;
      font-size: 0.9rem;
      font-weight: 700;
    }}

    .risk-badge.severity-critical {{
      box-shadow: 0 0 18px rgba(255, 59, 59, 0.22);
    }}

    .risk-badge.severity-high {{
      box-shadow: 0 0 16px rgba(255, 140, 0, 0.18);
    }}

    .risk-badge.severity-medium {{
      box-shadow: 0 0 14px rgba(255, 214, 10, 0.16);
    }}

    .risk-badge.severity-low {{
      box-shadow: 0 0 14px rgba(59, 130, 246, 0.16);
    }}

    .risk-badge.severity-info {{
      box-shadow: 0 0 14px rgba(34, 197, 94, 0.16);
    }}

    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 10px;
      margin-top: 14px;
    }}

    .meta-item {{
      color: var(--text-secondary);
      font-size: 0.93rem;
      line-height: 1.55;
    }}

    .meta-item strong {{
      color: var(--text-muted);
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }}

    .finding-copy {{
      margin-top: 16px;
      color: var(--text-secondary);
      line-height: 1.7;
    }}

    .finding-copy strong {{
      display: block;
      margin-bottom: 5px;
      color: var(--text-muted);
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }}

    .chip-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 12px;
    }}

    .chip {{
      padding: 6px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--bg-secondary);
      color: var(--cyan);
      font-size: 0.84rem;
      font-weight: 600;
    }}

    .secondary-grid {{
      display: grid;
      grid-template-columns: minmax(0, 1.2fr) minmax(320px, 0.8fr);
      gap: 18px;
    }}

    ul.clean {{
      margin: 10px 0 0;
      padding-left: 18px;
      color: var(--text-secondary);
      line-height: 1.6;
    }}

    details.raw {{
      margin-top: 16px;
    }}

    details.raw summary {{
      cursor: pointer;
      color: var(--neon);
      font-weight: 700;
    }}

    pre.markdown {{
      margin-top: 12px;
      padding: 16px;
      border-radius: 18px;
      background: var(--bg-secondary);
      border: 1px solid var(--border);
      color: #d0d8de;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: "Cascadia Code", "Consolas", monospace;
      font-size: 0.9rem;
      line-height: 1.6;
    }}

    .empty {{
      color: var(--text-muted);
      font-style: italic;
    }}

    @media (max-width: 1080px) {{
      .control-strip {{ grid-template-columns: 1fr; }}
      .control-strip > .panel {{
        min-height: auto;
        max-height: none;
      }}
      .secondary-grid {{ grid-template-columns: 1fr; }}
      .asset-grid {{ min-height: auto; }}
    }}

    @media (max-width: 720px) {{
      .page {{ width: min(100% - 20px, 100%); }}
      .hero {{ padding: 24px; border-radius: 24px; }}
      .panel, .stat-card, .finding-card, .asset-card {{ border-radius: 20px; }}
      .panel {{ padding: 18px; }}
      .section-head {{
        align-items: start;
        flex-direction: column;
      }}
      .results-count {{ white-space: normal; }}
    }}
  </style>
</head>
<body>
  <div class="page">
    <section class="hero">
      <h1>Security Findings Dashboard</h1>
      <p class="lede">A browser-friendly view of the consolidated scan results, with risk scores, plain-English explanations, evidence, and remediation guidance drawn from the same combined report.</p>
      <div class="hero-meta" id="hero-meta"></div>
      <div class="stats" id="stats"></div>
    </section>

    <section class="control-strip">
      <section class="panel">
        <div class="panel-eyebrow">Distribution</div>
        <h2>Risk Mix</h2>
        <p class="panel-copy">A quick snapshot of how the current scan results are distributed across severity levels.</p>
        <div class="severity-stack" id="severity-stack"></div>
      </section>

      <section class="panel">
        <div class="panel-eyebrow">Explore</div>
        <h2>Filters</h2>
        <p class="panel-copy">Narrow the report by severity or search terms and review the matching findings directly below.</p>
        <div class="filter-row" id="severity-filters"></div>
        <input class="search" id="search-box" type="search" placeholder="Search by title, asset, tool, or recommendation">
      </section>

      <section class="panel">
        <div class="panel-eyebrow">Inventory</div>
        <h2>Assets</h2>
        <p class="panel-copy">Detected hosts, services, technologies, and notable web paths captured in the consolidated report.</p>
        <div class="asset-grid" id="asset-list"></div>
      </section>
    </section>

    <main class="content-flow">
      <section class="panel">
        <div class="section-head">
          <div>
            <div class="panel-eyebrow">Filtered View</div>
            <h2>All Findings</h2>
          </div>
          <div class="results-count" id="results-count"></div>
        </div>
        <div class="finding-list" id="finding-list"></div>
      </section>

      <div class="secondary-grid">
        <section class="panel">
          <div class="panel-eyebrow">Priority</div>
          <h2>Top Findings</h2>
          <div class="finding-list" id="top-findings"></div>
        </section>

        <section class="panel">
          <div class="panel-eyebrow">Suppressed</div>
          <h2>Scanner Noise</h2>
          <ul class="clean" id="suppressed-list"></ul>
        </section>
      </div>

      <section class="panel">
        <div class="panel-eyebrow">Source</div>
        <h2>Raw Markdown</h2>
        <details class="raw" open>
          <summary>Show combined_scan_report.md</summary>
          <pre class="markdown" id="markdown-view"></pre>
        </details>
      </section>
    </main>
  </div>

  <script id="report-data" type="application/json">__REPORT_DATA__</script>
  <script>
    const data = JSON.parse(document.getElementById('report-data').textContent);
    const severityColors = {{
      Critical: 'var(--critical)',
      High: 'var(--high)',
      Medium: 'var(--medium)',
      Low: 'var(--low)',
      Info: 'var(--safe)'
    }};
    const severityOrder = ['All', 'Critical', 'High', 'Medium', 'Low', 'Info'];
    const state = {{ severity: 'All', query: '' }};

    const heroMeta = document.getElementById('hero-meta');
    const stats = document.getElementById('stats');
    const severityStack = document.getElementById('severity-stack');
    const severityFilters = document.getElementById('severity-filters');
    const assetList = document.getElementById('asset-list');
    const topFindings = document.getElementById('top-findings');
    const findingList = document.getElementById('finding-list');
    const suppressedList = document.getElementById('suppressed-list');
    const markdownView = document.getElementById('markdown-view');
    const searchBox = document.getElementById('search-box');
    const resultsCount = document.getElementById('results-count');

    function escapeHtml(value) {{
      return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }}

    function severityClass(label) {{
      return `severity-${String(label || '').toLowerCase()}`;
    }}

    function renderHero() {{
      const summary = data.summary;
      heroMeta.innerHTML = [
        `<span class="pill mono">Folder: ${escapeHtml(data.scan_folder)}</span>`,
        `<span class="pill mono">Assets: ${summary.assets.length}</span>`,
        `<span class="pill mono">Main findings: ${summary.total_findings}</span>`
      ].join('');

      const cards = [
        ['Critical', summary.severity_counts.Critical || 0],
        ['High', summary.severity_counts.High || 0],
        ['Medium', summary.severity_counts.Medium || 0],
        ['Low', summary.severity_counts.Low || 0]
      ];
      stats.innerHTML = cards.map(([label, value]) => `
        <article class="stat-card">
          <div class="stat-label">${label}</div>
          <div class="stat-value" style="color:${severityColors[label]}">${value}</div>
        </article>
      `).join('');
    }}

    function renderSeverityStack() {{
      const total = Math.max(1, data.findings.length);
      severityStack.innerHTML = ['Critical', 'High', 'Medium', 'Low', 'Info'].map((label) => {{
        const count = data.summary.severity_counts[label] || 0;
        const width = Math.max(4, Math.round((count / total) * 100));
        return `
          <div class="severity-row">
            <strong>${label}</strong>
            <div class="bar"><span style="width:${width}%; background:${severityColors[label]}"></span></div>
            <span class="mono">${count}</span>
          </div>
        `;
      }}).join('');
    }}

    function renderFilters() {{
      severityFilters.innerHTML = severityOrder.map((label) => `
        <button class="filter ${state.severity === label ? 'active' : ''}" data-severity="${label}">${label}</button>
      `).join('');
      severityFilters.querySelectorAll('button').forEach((button) => {{
        button.addEventListener('click', () => {{
          state.severity = button.dataset.severity;
          renderFilters();
          renderFindings();
        }});
      }});
    }}

    function renderAssets() {{
      assetList.innerHTML = data.assets.map((asset) => `
        <article class="asset-card">
          <h3 class="mono">${escapeHtml(asset.asset)}</h3>
          <div><strong>Services:</strong> <span class="mono">${escapeHtml((asset.services || []).join(', ') || 'None captured')}</span></div>
          <div><strong>Technologies:</strong> ${escapeHtml((asset.technologies || []).join(', ') || 'None captured')}</div>
          <div><strong>Notable paths:</strong> <span class="mono">${escapeHtml((asset.notable_paths || []).slice(0, 8).join(', ') || 'None captured')}</span></div>
        </article>
      `).join('');
    }}

    function findingMatches(finding) {{
      if (state.severity !== 'All' && finding.risk_label !== state.severity) {{
        return false;
      }}
      const query = state.query.trim().toLowerCase();
      if (!query) {{
        return true;
      }}
      const haystack = [
        finding.title,
        finding.asset,
        finding.location,
        finding.summary,
        finding.why_it_matters,
        finding.remediation,
        ...(finding.reported_by || [])
      ].join(' ').toLowerCase();
      return haystack.includes(query);
    }}

    function renderFindingCard(finding, index) {{
      const evidence = (finding.evidence || []).slice(0, 4).map((item) => `<li>${escapeHtml(item)}</li>`).join('');
      const tools = (finding.reported_by || []).map((tool) => `<span class="chip">${escapeHtml(tool)}</span>`).join('');
      const sourceText = (finding.sources || []).slice(0, 3).map((source) => `${source.tool} ${source.file_name}:${source.line_number}`).join(' | ');
      const severity = severityClass(finding.risk_label);
      return `
        <article class="finding-card ${severity}" style="animation-delay:${index * 35}ms">
          <div class="finding-top">
            <div>
              <h3>${escapeHtml(finding.title)}</h3>
              <div class="chip-row">${tools}</div>
            </div>
            <span class="risk-badge ${severity}" style="background:${severityColors[finding.risk_label]}">${finding.risk_label} ${finding.risk_score.toFixed(1)}</span>
          </div>
          <div class="meta-grid">
            <div class="meta-item"><strong>Asset</strong><br><span class="mono">${escapeHtml(finding.asset)}</span></div>
            <div class="meta-item"><strong>Location</strong><br><span class="mono">${escapeHtml(finding.location)}</span></div>
            <div class="meta-item"><strong>Status</strong><br>${escapeHtml(finding.status)}</div>
            <div class="meta-item"><strong>Confidence</strong><br><span class="mono">${escapeHtml(finding.confidence.toFixed(2))}</span></div>
          </div>
          <div class="finding-copy"><strong>Summary</strong>${escapeHtml(finding.summary)}</div>
          <div class="finding-copy"><strong>Why It Matters</strong>${escapeHtml(finding.why_it_matters)}</div>
          <div class="finding-copy"><strong>Remediation</strong>${escapeHtml(finding.remediation)}</div>
          <div class="finding-copy"><strong>Evidence</strong><ul class="clean">${evidence || '<li>No evidence captured</li>'}</ul></div>
          <div class="finding-copy"><strong>Source References</strong><span class="mono">${escapeHtml(sourceText || 'None captured')}</span></div>
        </article>
      `;
    }}

    function renderTopFindings() {{
      const items = (data.summary.top_findings || []).map((finding, index) => renderFindingCard(finding, index));
      topFindings.innerHTML = items.join('') || '<p class="empty">No top findings available.</p>';
    }}

    function renderFindings() {{
      const filtered = (data.findings || []).filter(findingMatches).filter((finding) => finding.risk_score >= 1.0);
      resultsCount.textContent = `${filtered.length} finding${filtered.length === 1 ? '' : 's'} shown`;
      if (!filtered.length) {{
        findingList.innerHTML = '<p class="empty">No findings match the current filter.</p>';
        return;
      }}
      findingList.innerHTML = filtered.map((finding, index) => renderFindingCard(finding, index)).join('');
    }}

    function renderSuppressed() {{
      suppressedList.innerHTML = (data.suppressed || []).map((item) => `<li>${escapeHtml(item)}</li>`).join('') || '<li class="empty">No suppressed noise entries.</li>';
    }}

    searchBox.addEventListener('input', (event) => {{
      state.query = event.target.value;
      renderFindings();
    }});

    markdownView.textContent = data.markdown;
    renderHero();
    renderSeverityStack();
    renderFilters();
    renderAssets();
    renderTopFindings();
    renderFindings();
    renderSuppressed();
  </script>
</body>
</html>
'''

    template = template.replace('{{', '{').replace('}}', '}')
    return template.replace('__REPORT_DATA__', data_json)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a self-contained HTML dashboard for the consolidated scan report.")
    parser.add_argument("--input-dir", required=True, help="Folder containing the raw scan reports.")
    parser.add_argument("--output", required=True, help="HTML file to write.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    input_dir = Path(args.input_dir).expanduser()
    output_path = Path(args.output).expanduser()
    payload = build_payload(input_dir)
    html = build_dashboard_html(payload)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html, encoding="utf-8")
    print(f"Wrote dashboard to {output_path}")


if __name__ == "__main__":
    main()
