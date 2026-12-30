#!/usr/bin/env python3
"""
Excel report generator for scanner results.

Produces a single .xlsx workbook with these organized sheets:
  1. Overview             — summary counts + scan metadata
  2. Dead Code            — unused declarations/imports with code snippets
  3. Commented Code       — commented-out code with snippets
  4. PII / Secrets        — sensitive data findings (masked evidence)
  5. Charts               — native Excel bar/pie charts (graphical summary)
  6. File Distribution    — findings grouped per source file
  7. Package Distribution — findings grouped per package/folder

Styling: branded header bar, frozen panes, auto-filter, conditional
formatting (severity/confidence colour bands), wrapped snippet cells with a
monospace font, and column auto-width.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from code_scanner import ScanResult


# --------------------------------------------------------------------------- #
# Palette / constants
# --------------------------------------------------------------------------- #
BRAND = "1F4E79"          # deep blue
BRAND_LIGHT = "2E75B6"    # medium blue
HEADER_FILL = PatternFill("solid", fgColor=BRAND)
HEADER_FONT = Font(color="FFFFFF", bold=True, size=11, name="Calibri")
TITLE_FILL = PatternFill("solid", fgColor="1A1A2E")
TITLE_FONT = Font(color="FFFFFF", bold=True, size=14, name="Calibri")

SEVERITY_HIGH = PatternFill("solid", fgColor="FCE4E4")     # light red
SEVERITY_MED = PatternFill("solid", fgColor="FFF4D6")      # light amber
SEVERITY_LOW = PatternFill("solid", fgColor="E7F4E7")      # light green

CODE_FONT = Font(name="Consolas", size=9)
BODY_FONT = Font(name="Calibri", size=10)
BOLD = Font(name="Calibri", size=10, bold=True)

THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center")

CONFIDENCE_FILL = {
    "High": SEVERITY_HIGH,
    "Medium": SEVERITY_MED,
    "Low": SEVERITY_LOW,
}

SEVERITY_FILL = {
    "Critical": PatternFill("solid", fgColor="C0392B"),
    "High": SEVERITY_HIGH,
    "Medium": SEVERITY_MED,
    "Low": SEVERITY_LOW,
}


def _package_of(filepath: str) -> str:
    """Return the top-level package/directory name of a file path.

    For Java (`src/main/java/com/example/X.java`) this yields the package root
    (e.g. `com.example`); for flat projects it yields the top folder (or
    `<root>` for files at the project root). Kept simple and heuristic.
    """
    parts = Path(filepath).parts
    if len(parts) <= 1:
        return "<root>"
    # If it looks like a Java/Maven package path, collapse to package root.
    path_str = filepath.replace("\\", "/")
    markers = ("/src/main/java/", "/src/test/java/", "/src/main/kotlin/")
    for marker in markers:
        if marker in path_str:
            after = path_str.split(marker, 1)[1]
            pkg_parts = after.split("/")[:-1]  # drop the file name
            if pkg_parts:
                return ".".join(pkg_parts)
            return "<default>"
    # Otherwise use the first meaningful directory component.
    for part in parts[:-1]:
        if part not in {"src", "main", "java", "test", "lib", "app"}:
            return part
    return parts[0] if len(parts) > 1 else "<root>"


def _style_header(ws, headers: list[str]) -> None:
    """Write a styled header row and freeze it."""
    for col, text in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col, value=text)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.border = BORDER
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    ws.freeze_panes = "A2"
    ws.row_dimensions[1].height = 26
    ws.auto_filter.ref = ws.dimensions


def _title_row(ws, title: str, ncols: int) -> None:
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=ncols)
    cell = ws.cell(row=1, column=1, value=title)
    cell.fill = TITLE_FILL
    cell.font = TITLE_FONT
    cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.row_dimensions[1].height = 30


def _autosize(ws, widths: dict[int, int], min_w: int = 8, max_w: int = 60) -> None:
    """Set column widths from an explicit width map."""
    for col, w in widths.items():
        ws.column_dimensions[get_column_letter(col)].width = max(min_w, min(w, max_w))


def _write_rows(ws, rows: list[list], start_row: int = 2) -> None:
    for r, row in enumerate(rows, start=start_row):
        for c, value in enumerate(row, start=1):
            cell = ws.cell(row=r, column=c, value=value)
            cell.border = BORDER
            cell.font = BODY_FONT
            cell.alignment = WRAP


def _apply_confidence(ws, col_idx: int, start_row: int, end_row: int) -> None:
    """Colour-code a confidence column."""
    for r in range(start_row, end_row + 1):
        cell = ws.cell(row=r, column=col_idx)
        value = (cell.value or "").strip()
        fill = CONFIDENCE_FILL.get(value)
        if fill:
            cell.fill = fill
            cell.font = BOLD


def generate_excel(result: ScanResult, output_path: Path,
                   project_path: str = "") -> Path:
    wb = Workbook()

    # ====================================================================== #
    # 1) Overview
    # ====================================================================== #
    ws = wb.active
    ws.title = "Overview"

    n_dead = len(result.dead_code)
    n_comment = len(result.commented_code)
    n_pii = len(result.pii)

    by_kind: dict[str, int] = {}
    for f in result.dead_code:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
    by_lang: dict[str, int] = {}
    for f in result.dead_code:
        by_lang[f.language] = by_lang.get(f.language, 0) + 1
    pii_by_cat: dict[str, int] = {}
    for f in result.pii:
        pii_by_cat[f.category] = pii_by_cat.get(f.category, 0) + 1

    ws.sheet_view.showGridLines = False
    ws.column_dimensions["A"].width = 4
    ws.column_dimensions["B"].width = 34
    ws.column_dimensions["C"].width = 14

    _title_row(ws, "Dead Code & Compliance Scan Report", 3)

    ws.merge_cells("A3:C3")
    meta = ws.cell(row=3, column=1, value=f"Project: {project_path or '(root)'}")
    meta.font = BOLD
    meta.alignment = Alignment(vertical="center")

    metrics = [
        ("Total files scanned", result.files_scanned),
        ("Total declarations analysed", result.total_declarations),
        ("Dead / unused code findings", n_dead),
        ("Commented-out code blocks", n_comment),
        ("PII / secrets findings", n_pii),
    ]
    r = 5
    ws.cell(row=r, column=2, value="METRIC").font = HEADER_FONT
    ws.cell(row=r, column=2).fill = HEADER_FILL
    ws.cell(row=r, column=3, value="COUNT").font = HEADER_FONT
    ws.cell(row=r, column=3).fill = HEADER_FILL
    r += 1
    for name, val in metrics:
        ws.cell(row=r, column=2, value=name).font = BODY_FONT
        c = ws.cell(row=r, column=3, value=val)
        c.font = BOLD
        c.alignment = CENTER
        r += 1

    r += 1
    ws.cell(row=r, column=2, value="Dead code by kind").font = HEADER_FONT
    ws.cell(row=r, column=2).fill = PatternFill("solid", fgColor=BRAND_LIGHT)
    r += 1
    for kind, cnt in sorted(by_kind.items(), key=lambda kv: -kv[1]):
        ws.cell(row=r, column=2, value=kind).font = BODY_FONT
        c = ws.cell(row=r, column=3, value=cnt)
        c.font = BOLD
        c.alignment = CENTER
        r += 1

    if by_lang:
        r += 1
        ws.cell(row=r, column=2, value="Dead code by language").font = HEADER_FONT
        ws.cell(row=r, column=2).fill = PatternFill("solid", fgColor=BRAND_LIGHT)
        r += 1
        for lang, cnt in sorted(by_lang.items(), key=lambda kv: -kv[1]):
            ws.cell(row=r, column=2, value=lang).font = BODY_FONT
            c = ws.cell(row=r, column=3, value=cnt)
            c.font = BOLD
            c.alignment = CENTER
            r += 1

    if pii_by_cat:
        r += 1
        ws.cell(row=r, column=2, value="PII by category").font = HEADER_FONT
        ws.cell(row=r, column=2).fill = PatternFill("solid", fgColor="B03A2E")
        r += 1
        for cat, cnt in sorted(pii_by_cat.items(), key=lambda kv: -kv[1]):
            ws.cell(row=r, column=2, value=cat).font = BODY_FONT
            c = ws.cell(row=r, column=3, value=cnt)
            c.font = BOLD
            c.alignment = CENTER
            r += 1

    # ====================================================================== #
    # 2) Dead Code
    # ====================================================================== #
    ws = wb.create_sheet("Dead Code")
    headers = ["Language", "Kind", "Name", "File", "Line", "References",
               "Confidence", "Reason", "Code Snippet"]
    _style_header(ws, headers)
    rows = [
        [f.language, f.kind, f.name, f.file, f.line, f.references,
         f.confidence, f.reason, f.snippet]
        for f in result.dead_code
    ]
    _write_rows(ws, rows)
    if rows:
        _apply_confidence(ws, 7, 2, len(rows) + 1)
        for r in range(2, len(rows) + 2):
            ws.cell(row=r, column=9).font = CODE_FONT
            ws.cell(row=r, column=9).alignment = WRAP
    _autosize(ws, {1: 12, 2: 12, 3: 22, 4: 40, 5: 8, 6: 10, 7: 12, 8: 48, 9: 70})

    # ====================================================================== #
    # 3) Commented Code
    # ====================================================================== #
    ws = wb.create_sheet("Commented Code")
    headers = ["File", "Line", "End Line", "Reason", "Code Snippet"]
    _style_header(ws, headers)
    rows = [
        [f.file, f.line, f.end_line, f.reason, f.snippet]
        for f in result.commented_code
    ]
    _write_rows(ws, rows)
    if rows:
        for r in range(2, len(rows) + 2):
            ws.cell(row=r, column=5).font = CODE_FONT
            ws.cell(row=r, column=5).alignment = WRAP
    _autosize(ws, {1: 40, 2: 8, 3: 10, 4: 40, 5: 80})

    # ====================================================================== #
    # 4) PII / Secrets
    # ====================================================================== #
    ws = wb.create_sheet("PII Secrets")
    headers = ["Category", "Evidence (Masked)", "File", "Line", "Column",
               "Confidence", "Severity", "Details", "Remediation"]
    _style_header(ws, headers)
    rows = [
        [f.category, f.evidence, f.file, f.line, f.column, f.confidence,
         getattr(f, "severity", ""), f.details, getattr(f, "remediation", "")]
        for f in result.pii
    ]
    _write_rows(ws, rows)
    if rows:
        _apply_confidence(ws, 6, 2, len(rows) + 1)
        for r in range(2, len(rows) + 2):
            ws.cell(row=r, column=2).font = CODE_FONT
            ws.cell(row=r, column=2).fill = PatternFill("solid", fgColor="FDEDEC")
            sev = ws.cell(row=r, column=7)
            fill = SEVERITY_FILL.get(sev.value or "")
            if fill:
                sev.fill = fill
                sev.font = BOLD
    _autosize(ws, {1: 16, 2: 30, 3: 40, 4: 8, 5: 8, 6: 12, 7: 12, 8: 36, 9: 48})

    _add_charts_sheet(wb, result)
    _add_file_distribution_sheet(wb, result)
    _add_package_distribution_sheet(wb, result)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(output_path)
    return output_path


# --------------------------------------------------------------------------- #
# Charts & distribution sheets
# --------------------------------------------------------------------------- #
def _write_label_value(ws, row: int, label: str, value: int,
                       label_font: Font | None = None,
                       value_font: Font | None = None) -> int:
    """Write a two-column (label, value) row; returns the next row index."""
    c1 = ws.cell(row=row, column=1, value=label)
    c2 = ws.cell(row=row, column=2, value=value)
    c1.font = label_font or BODY_FONT
    c2.font = value_font or BOLD
    c2.alignment = CENTER
    return row + 1


def _add_charts_sheet(wb: Workbook, result: ScanResult) -> None:
    ws = wb.create_sheet("Charts")
    ws.sheet_view.showGridLines = False
    _title_row(ws, "Graphical Summary", 2)

    # --- Data block 1: total findings by category (for bar chart) ---
    ws.cell(row=3, column=1, value="Category").font = HEADER_FONT
    ws.cell(row=3, column=1).fill = HEADER_FILL
    ws.cell(row=3, column=2, value="Count").font = HEADER_FONT
    ws.cell(row=3, column=2).fill = HEADER_FILL

    totals = [
        ("Dead Code", len(result.dead_code)),
        ("Commented Code", len(result.commented_code)),
        ("PII / Secrets", len(result.pii)),
    ]
    r = 4
    for label, value in totals:
        r = _write_label_value(ws, r, label, value)

    # Bar chart for totals
    bar = BarChart()
    bar.type = "col"
    bar.style = 10
    bar.title = "Findings by Category"
    bar.y_axis.title = "Count"
    bar.x_axis.title = "Category"
    data = Reference(ws, min_col=2, min_row=3, max_row=3 + len(totals))
    cats = Reference(ws, min_col=1, min_row=4, max_row=3 + len(totals))
    bar.add_data(data, titles_from_data=True)
    bar.set_categories(cats)
    bar.width = 14
    bar.height = 9
    ws.add_chart(bar, "E3")

    # --- Data block 2: dead code by confidence (pie) ---
    start = r + 2
    ws.cell(row=start, column=1, value="Dead Code by Confidence").font = HEADER_FONT
    ws.cell(row=start, column=1).fill = PatternFill("solid", fgColor=BRAND_LIGHT)
    ws.cell(row=start + 1, column=1, value="Confidence").font = BOLD
    ws.cell(row=start + 1, column=2, value="Count").font = BOLD
    conf = Counter(f.confidence for f in result.dead_code)
    rr = start + 2
    for label, value in sorted(conf.items()):
        rr = _write_label_value(ws, rr, label, value)

    if conf:
        pie = PieChart()
        pie.title = "Dead Code Confidence"
        pie.add_data(Reference(ws, min_col=2, min_row=start + 1,
                               max_row=start + 1 + len(conf)),
                     titles_from_data=True)
        pie.set_categories(Reference(ws, min_col=1, min_row=start + 2,
                                     max_row=start + 1 + len(conf)))
        pie.width = 11
        pie.height = 9
        ws.add_chart(pie, "E18")

    # --- Data block 3: PII by severity (pie) ---
    start2 = rr + 2
    ws.cell(row=start2, column=1, value="PII by Severity").font = HEADER_FONT
    ws.cell(row=start2, column=1).fill = PatternFill("solid", fgColor="B03A2E")
    ws.cell(row=start2 + 1, column=1, value="Severity").font = BOLD
    ws.cell(row=start2 + 1, column=2, value="Count").font = BOLD
    sev = Counter(getattr(f, "severity", "") or "Unknown" for f in result.pii)
    rr2 = start2 + 2
    for label, value in sorted(sev.items()):
        rr2 = _write_label_value(ws, rr2, label, value)

    if sev:
        pie2 = PieChart()
        pie2.title = "PII Severity"
        pie2.add_data(Reference(ws, min_col=2, min_row=start2 + 1,
                                max_row=start2 + 1 + len(sev)),
                      titles_from_data=True)
        pie2.set_categories(Reference(ws, min_col=1, min_row=start2 + 2,
                                      max_row=start2 + 1 + len(sev)))
        pie2.width = 11
        pie2.height = 9
        ws.add_chart(pie2, "E33")

    ws.column_dimensions["A"].width = 26
    ws.column_dimensions["B"].width = 12


def _add_file_distribution_sheet(wb: Workbook, result: ScanResult) -> None:
    ws = wb.create_sheet("File Distribution")
    headers = ["File", "Dead Code", "Commented Code", "PII / Secrets", "Total"]
    _style_header(ws, headers)

    counter: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for f in result.dead_code:
        counter[f.file][0] += 1
    for f in result.commented_code:
        counter[f.file][1] += 1
    for f in result.pii:
        counter[f.file][2] += 1

    rows = sorted(
        ((file, dead, comment, pii, dead + comment + pii)
         for file, (dead, comment, pii) in counter.items()),
        key=lambda row: -row[4],
    )
    _write_rows(ws, [[f, d, c, p, t] for f, d, c, p, t in rows])
    _autosize(ws, {1: 50, 2: 12, 3: 16, 4: 14, 5: 10})


def _add_package_distribution_sheet(wb: Workbook, result: ScanResult) -> None:
    ws = wb.create_sheet("Package Distribution")
    headers = ["Package", "Dead Code", "Commented Code", "PII / Secrets", "Total"]
    _style_header(ws, headers)

    counter: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for f in result.dead_code:
        counter[_package_of(f.file)][0] += 1
    for f in result.commented_code:
        counter[_package_of(f.file)][1] += 1
    for f in result.pii:
        counter[_package_of(f.file)][2] += 1

    rows = sorted(
        ((pkg, dead, comment, pii, dead + comment + pii)
         for pkg, (dead, comment, pii) in counter.items()),
        key=lambda row: -row[4],
    )
    _write_rows(ws, [[p, d, c, pii, t] for p, d, c, pii, t in rows])
    _autosize(ws, {1: 40, 2: 12, 3: 16, 4: 14, 5: 10})


if __name__ == "__main__":
    import sys
    from code_scanner import scan_project

    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("dead_code_report.xlsx")
    result = scan_project(root)
    path = generate_excel(result, out, str(root))
    print(f"Written: {path}")
    print(f"  Dead code: {len(result.dead_code)}")
    print(f"  Commented code: {len(result.commented_code)}")
    print(f"  PII: {len(result.pii)}")