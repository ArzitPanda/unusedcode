#!/usr/bin/env python3
"""
Self-contained HTML report generator for scanner results.

Produces a single .html file (zero external assets — inline CSS/JS) with:
  * A branded header + summary cards
  * Tabbed sections: Dead Code, Commented Code, PII / Secrets
  * Syntax-agnostic, escaped code snippets in monospace blocks
  * Search/filter box + per-table sorting
  * Confidence (High/Medium/Low) colour badges
"""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime
from pathlib import Path

from code_scanner import ScanResult


def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _badge(confidence: str) -> str:
    cls = {
        "High": "badge high",
        "Medium": "badge medium",
        "Low": "badge low",
        "Critical": "badge critical",
    }.get(confidence, "badge neutral")
    return f'<span class="{cls}">{_esc(confidence)}</span>'


def _snippet_block(code: str) -> str:
    if not code:
        return '<pre class="code empty">—</pre>'
    return f'<pre class="code">{_esc(code)}</pre>'


def _stat_card(label: str, value: int | str, color: str) -> str:
    return (
        f'<div class="card"><div class="card-value" style="color:{color}">'
        f"{value}</div><div class=\"card-label\">{_esc(label)}</div></div>"
    )


def build_html(result: ScanResult, project_path: str = "") -> str:
    n_dead = len(result.dead_code)
    n_comment = len(result.commented_code)
    n_pii = len(result.pii)

    by_lang = Counter(f.language for f in result.dead_code)
    pii_by_cat = Counter(f.category for f in result.pii)

    # --- summary cards ---
    cards = "".join([
        _stat_card("Files Scanned", result.files_scanned, "#1f4e79"),
        _stat_card("Declarations", result.total_declarations, "#2e75b6"),
        _stat_card("Dead Code", n_dead, "#c0392b"),
        _stat_card("Commented Code", n_comment, "#b9770e"),
        _stat_card("PII / Secrets", n_pii, "#8e44ad"),
    ])

    # --- dead code rows ---
    dead_rows = []
    for f in result.dead_code:
        dead_rows.append(
            "<tr>"
            f"<td>{_esc(f.language)}</td>"
            f"<td>{_esc(f.kind)}</td>"
            f"<td><code>{_esc(f.name)}</code></td>"
            f"<td>{_esc(f.file)}:{f.line}</td>"
            f"<td class='num'>{f.references}</td>"
            f"<td>{_badge(f.confidence)}</td>"
            f"<td class='detail'><div class='reason'>{_esc(f.reason)}</div>"
            f"{_snippet_block(f.snippet)}</td>"
            "</tr>"
        )

    comment_rows = []
    for f in result.commented_code:
        comment_rows.append(
            "<tr>"
            f"<td>{_esc(f.file)}</td>"
            f"<td class='num'>{f.line}</td>"
            f"<td class='num'>{f.end_line}</td>"
            f"<td>{_esc(f.reason)}</td>"
            f"<td class='detail'>{_snippet_block(f.snippet)}</td>"
            "</tr>"
        )

    pii_rows = []
    for f in result.pii:
        severity = getattr(f, "severity", "") or ""
        remediation = getattr(f, "remediation", "") or ""
        pii_rows.append(
            "<tr>"
            f"<td>{_esc(f.category)}</td>"
            f"<td><code class='evidence'>{_esc(f.evidence)}</code></td>"
            f"<td>{_esc(f.file)}:{f.line}</td>"
            f"<td>{_badge(f.confidence)}</td>"
            f"<td>{_esc(severity)}</td>"
            f"<td>{_esc(getattr(f, 'details', '') or '')}"
            + (f"<div class='reason'>{_esc(remediation)}</div>" if remediation else "")
            + "</td>"
            "</tr>"
        )

    # --- language / category chips ---
    lang_chips = "".join(
        f'<span class="chip">{_esc(k)} · {v}</span>'
        for k, v in sorted(by_lang.items(), key=lambda kv: -kv[1])
    )
    cat_chips = "".join(
        f'<span class="chip warn">{_esc(k)} · {v}</span>'
        for k, v in sorted(pii_by_cat.items(), key=lambda kv: -kv[1])
    )

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dead Code & Compliance Report</title>
<style>
:root{{
  --brand:#1f4e79; --brand-2:#2e75b6; --bg:#f4f6f9; --card:#ffffff;
  --border:#e3e8ee; --text:#2c3e50; --muted:#7f8c9b;
  --high:#e74c3c; --med:#e67e22; --low:#27ae60; --crit:#8e44ad;
}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:'Segoe UI',system-ui,-apple-system,sans-serif;
  background:var(--bg);color:var(--text);line-height:1.5}}
header{{background:linear-gradient(135deg,var(--brand),var(--brand-2));
  color:#fff;padding:28px 40px}}
header h1{{margin:0;font-size:24px;font-weight:700}}
header p{{margin:6px 0 0;color:#cfe3f5;font-size:13px}}
.wrap{{max-width:1280px;margin:0 auto;padding:24px 40px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:14px;margin:-12px 0 24px}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:10px;
  padding:16px 18px;box-shadow:0 1px 2px rgba(0,0,0,.04)}}
.card-value{{font-size:30px;font-weight:800}}
.card-label{{font-size:12px;color:var(--muted);text-transform:uppercase;
  letter-spacing:.04em;margin-top:2px}}
.tabs{{display:flex;gap:4px;border-bottom:2px solid var(--border);margin-bottom:2px}}
.tabs button{{background:none;border:none;padding:12px 18px;font-size:14px;
  font-weight:600;color:var(--muted);cursor:pointer;border-bottom:3px solid transparent}}
.tabs button.active{{color:var(--brand);border-bottom-color:var(--brand-2)}}
.panel{{display:none}}
.panel.active{{display:block}}
.chips{{margin:16px 0}}
.chip{{display:inline-block;background:#eaf2fa;color:var(--brand);
  border-radius:14px;padding:4px 12px;font-size:12px;margin:0 6px 6px 0}}
.chip.warn{{background:#fdecea;color:var(--high)}}
.toolbar{{display:flex;gap:10px;align-items:center;margin:10px 0}}
.toolbar input{{flex:1;max-width:340px;padding:8px 12px;border:1px solid var(--border);
  border-radius:8px;font-size:13px}}
table{{width:100%;border-collapse:collapse;background:var(--card);
  border:1px solid var(--border);border-radius:10px;overflow:hidden;font-size:13px}}
thead th{{background:var(--brand-2);color:#fff;text-align:left;padding:10px 12px;
  font-weight:600;cursor:pointer;position:sticky;top:0;white-space:nowrap}}
tbody td{{padding:8px 12px;border-top:1px solid var(--border);vertical-align:top}}
tbody tr:hover{{background:#f0f6fc}}
td.num{{text-align:right;font-variant-numeric:tabular-nums}}
.badge{{display:inline-block;border-radius:12px;padding:2px 10px;font-size:11px;
  font-weight:700;color:#fff}}
.badge.high{{background:var(--high)}} .badge.medium{{background:var(--med)}}
.badge.low{{background:var(--low)}} .badge.critical{{background:var(--crit)}}
.badge.neutral{{background:#95a5a6}}
.code{{background:#0f1720;color:#d6e2f0;padding:10px 12px;border-radius:6px;
  font-family:'Cascadia Code',Consolas,monospace;font-size:12px;overflow-x:auto;
  white-space:pre-wrap;word-break:break-word;margin:6px 0 0}}
.code.empty{{color:#667;background:#f0f2f5}}
.reason{{color:var(--muted);font-size:12px;margin-bottom:4px}}
.evidence{{color:var(--high);font-family:Consolas,monospace}}
footer{{color:var(--muted);font-size:12px;padding:24px 40px;text-align:center}}
.empty{{color:var(--muted);text-align:center;padding:40px;font-style:italic}}
</style>
</head>
<body>
<header>
  <h1>Dead Code &amp; Compliance Report</h1>
  <p>{_esc(project_path or '(project root)')} · Generated {generated}</p>
</header>
<div class="wrap">
  <div class="cards">{cards}</div>

  <div class="tabs">
    <button class="active" data-panel="dead">Dead Code ({n_dead})</button>
    <button data-panel="comment">Commented Code ({n_comment})</button>
    <button data-panel="pii">PII / Secrets ({n_pii})</button>
  </div>

  <div id="dead" class="panel active">
    <div class="chips">{lang_chips}</div>
    <div class="toolbar"><input class="filter" placeholder="Filter dead code…" data-table="dead-tbl"></div>
    <div class="table-scroll"><table id="dead-tbl">
      <thead><tr>
        <th data-k="0">Language</th><th data-k="1">Kind</th><th data-k="2">Name</th>
        <th data-k="3">Location</th><th data-k="4">Refs</th>
        <th data-k="5">Confidence</th><th>Detail</th>
      </tr></thead>
      <tbody>{''.join(dead_rows) or '<tr><td colspan="7" class="empty">No dead code found.</td></tr>'}</tbody>
    </table></div>
  </div>

  <div id="comment" class="panel">
    <div class="toolbar"><input class="filter" placeholder="Filter commented code…" data-table="comment-tbl"></div>
    <div class="table-scroll"><table id="comment-tbl">
      <thead><tr>
        <th data-k="0">File</th><th data-k="1">Line</th><th data-k="2">End</th>
        <th data-k="3">Reason</th><th>Code</th>
      </tr></thead>
      <tbody>{''.join(comment_rows) or '<tr><td colspan="5" class="empty">No commented-out code found.</td></tr>'}</tbody>
    </table></div>
  </div>

  <div id="pii" class="panel">
    <div class="chips">{cat_chips}</div>
    <div class="toolbar"><input class="filter" placeholder="Filter secrets…" data-table="pii-tbl"></div>
    <div class="table-scroll"><table id="pii-tbl">
      <thead><tr>
        <th data-k="0">Category</th><th data-k="1">Evidence</th><th data-k="2">Location</th>
        <th data-k="3">Confidence</th><th data-k="4">Severity</th><th data-k="5">Details</th>
      </tr></thead>
      <tbody>{''.join(pii_rows) or '<tr><td colspan="6" class="empty">No PII / secrets found.</td></tr>'}</tbody>
    </table></div>
  </div>
</div>
<footer>Generated by Dead Code Scanner · Results are heuristic review candidates, not deletion instructions.</footer>
<script>
(function(){{
  'use strict';
  // Tabs
  var tabs = document.querySelectorAll('.tabs button');
  tabs.forEach(function(btn){{
    btn.addEventListener('click', function(){{
      tabs.forEach(function(b){{ b.classList.remove('active'); }});
      btn.classList.add('active');
      document.querySelectorAll('.panel').forEach(function(p){{
        p.classList.remove('active');
      }});
      document.getElementById(btn.dataset.panel).classList.add('active');
    }});
  }});

  // Filter
  document.querySelectorAll('input.filter').forEach(function(input){{
    input.addEventListener('input', function(){{
      var tbl = document.getElementById(input.dataset.table);
      var q = input.value.toLowerCase();
      tbl.querySelectorAll('tbody tr').forEach(function(tr){{
        tr.style.display = tr.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none';
      }});
    }});
  }});

  // Sortable headers
  document.querySelectorAll('th[data-k]').forEach(function(th){{
    th.addEventListener('click', function(){{
      var tbl = th.closest('table');
      var tbody = tbl.querySelector('tbody');
      var k = parseInt(th.dataset.k, 10);
      var rows = Array.from(tbody.querySelectorAll('tr'));
      var empty = rows.length && rows[0].querySelector('.empty');
      if (empty) return;
      var dir = th.dataset.dir === 'asc' ? 'desc' : 'asc';
      th.dataset.dir = dir;
      rows.sort(function(a, b){{
        var av = a.cells[k] ? a.cells[k].textContent.trim() : '';
        var bv = b.cells[k] ? b.cells[k].textContent.trim() : '';
        var an = parseFloat(av), bn = parseFloat(bv);
        var cmp;
        if (!isNaN(an) && !isNaN(bn)) cmp = an - bn;
        else cmp = av.localeCompare(bv, undefined, {{numeric:true}});
        return dir === 'asc' ? cmp : -cmp;
      }});
      rows.forEach(function(r){{ tbody.appendChild(r); }});
    }});
  }});
}})();
</script>
</body>
</html>"""


def generate_html(result: ScanResult, output_path: Path, project_path: str = "") -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(build_html(result, project_path), encoding="utf-8")
    return output_path


if __name__ == "__main__":
    import sys
    from code_scanner import scan_project

    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("dead_code_report.html")
    result = scan_project(root)
    path = generate_html(result, out, str(root))
    print(f"Written: {path}")
    print(f"  Dead code: {len(result.dead_code)}")
    print(f"  Commented code: {len(result.commented_code)}")
    print(f"  PII: {len(result.pii)}")