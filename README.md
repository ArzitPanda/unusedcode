# Dead Code Scanner

A desktop code-quality & compliance scanner that analyzes a source tree and reports:

1. **Dead / unused code** — unused declarations (methods, functions, classes, fields, variables, parameters, locals) and unused imports — with **scope-aware** reference matching to reduce false positives.
2. **Commented-out ("zombie") code** — code blocks left behind inside comments.
3. **PII & secrets** — sensitive data that should never live in source code, with severity & remediation hints, and a **mask/unmask** toggle.

## What it detects (PII / secrets)

| Category | Examples |
|----------|----------|
| Aadhaar | `4520 1234 5678 9012` (Verhoeff-validated) |
| PAN | `ABCDE1234F` |
| Card numbers | `4111 1111 1111 1111` (Luhn-validated, Visa/MC/Amex/Discover) |
| Mobile | Indian `9876543210`, `+91…` and international forms |
| Email | `user@example.com` |
| SSN | `123-45-6789` |
| Bank IFSC / IBAN | `HDFC0001234`, `DE89370400440532013000` |
| AWS keys | `AKIA…`, `ASIA…`, AWS secret access key |
| Google | API key `AIza…`, OAuth client id |
| GitHub / Slack / Stripe | `ghp_…`, `xoxb-…`, `sk_live_…` |
| JWT | `eyJ….….…` |
| Secrets | `api_key`, `password`, `token`, `client_secret` assignments |
| Private keys | `-----BEGIN PRIVATE KEY-----` |
| High-entropy strings | 32+ char mixed-case strings in secret-like variables |

Evidence is **masked by default** (e.g. `******234F`). Untick **"Mask PII values"**
in the GUI to show the full value. Every finding carries a **severity**
(Critical / High / Medium / Low) and a **remediation** hint (e.g. rotate credential
and move to a secrets manager).

## Supported languages

Java (including Maven layouts, packages, Spring/JAX-RS) · JavaScript · TypeScript ·
JSX/TSX · Python · Go · Ruby (plus broad text-based PII scanning for config/script files)

## Ignored directories (dependencies & build output)

The scanner **never** scans third-party / generated files, including: `node_modules`,
`.venv`/`venv`/`env`, `site-packages`, `__pycache__`, `vendor`, `target`, `.gradle`,
`bin`/`obj`, `dist`/`build`/`out`, `coverage`, `.next`/`.nuxt`, `.idea`/`.vscode`,
plus `.git` and other VCS/cache/tooling folders. Only first-party source is analyzed.

## Requirements

```
python -m pip install openpyxl tree-sitter-language-pack
```

## Usage

### GUI (recommended)

```
python deadcode_gui.py
```

1. **Browse** to your project folder (or paste the path).
2. Toggle options: *"Include test/spec directories"*, *"Scan for PII / secrets"*,
   and *"Mask PII values"*.
3. Click **Scan Now** — the **Activity Log** shows each file as it's scanned, with a
   progress bar and a live **ETA**.
4. Review results across the three tabs (search + sort + a detail pane showing the code snippet).
5. Click **Export Excel** or **Export HTML** to save a styled report.

### Command line

```
python code_scanner.py <project-path>                    # print summary
python excel_report.py <project-path> <output.xlsx>      # Excel with code snippets
python html_report.py <project-path> <output.html>       # self-contained HTML report
```

## Project layout

| File | Purpose |
|------|---------|
| `code_scanner.py` | Core AST-based dead-code + commented-code engine (scope-aware, progress callbacks) |
| `pii_detector.py` | PII / secrets detection (regex + checksum + entropy, mask/unmask) |
| `excel_report.py` | Styled `.xlsx` generator with code snippets |
| `html_report.py` | Self-contained `.html` report (tabs, search, sort, snippets) |
| `deadcode_gui.py` | Tkinter `ttk` desktop GUI (live log + ETA) |
| `dead_code_scanner_ast.py` | Original standalone scanner (kept for reference) |

## Excel report sheets

1. **Overview** — metrics, dead-code-by-kind/language, PII-by-category.
2. **Dead Code** — language/kind/name/file/line/refs/confidence/reason + code snippet.
3. **Commented Code** — file/line/end-line/reason + snippet.
4. **PII Secrets** — category/masked-or-full-evidence/file/line/confidence/**severity**/details/**remediation**.

## Disclaimer

Results are **heuristic review candidates**, never automatic-deletion instructions.
Public/exported APIs, reflection, dependency injection, and dynamic dispatch may be
invisible to static analysis. Always review before refactoring.

| Category | Examples |
|----------|----------|
| Aadhaar | `4520 1234 5678 9012` (Verhoeff-validated) |
| PAN | `ABCDE1234F` |
| Card numbers | `4111 1111 1111 1111` (Luhn-validated, Visa/MC/Amex/Discover) |
| Mobile | Indian `9876543210`, `+91…` and international forms |
| Email | `user@example.com` |
| SSN | `123-45-6789` |
| Bank IFSC / IBAN | `HDFC0001234`, `DE89370400440532013000` |
| AWS keys | `AKIA…`, `ASIA…`, AWS secret access key |
| Google | API key `AIza…`, OAuth client id |
| GitHub / Slack / Stripe | `ghp_…`, `xoxb-…`, `sk_live_…` |
| JWT | `eyJ….….…` |
| Secrets | `api_key`, `password`, `token`, `client_secret` assignments |
| Private keys | `-----BEGIN PRIVATE KEY-----` |
| High-entropy strings | 32+ char mixed-case strings in secret-like variables |

Evidence is **masked** (e.g. `******234F`) in the report. Every finding carries a
**severity** (Critical / High / Medium / Low) and a **remediation** hint (e.g. rotate
credential and move to a secrets manager).

## Supported languages

Java · JavaScript · TypeScript · JSX/TSX · Python · Go · Ruby
(plus broad text-based PII scanning for config/script files)

## Ignored directories (dependencies & build output)

The scanner **never** scans third-party / generated files, including: `node_modules`,
`.venv`/`venv`/`env`, `site-packages`, `__pycache__`, `vendor`, `target`, `.gradle`,
`bin`/`obj`, `dist`/`build`/`out`, `coverage`, `.next`/`.nuxt`, `.idea`/`.vscode`,
plus `.git` and other VCS/cache/tooling folders. Only first-party source is analyzed.

## Requirements

```
python -m pip install openpyxl tree-sitter-language-pack
```

## Usage

### GUI (recommended)

```
python deadcode_gui.py
```

1. **Browse** to your project folder (or paste the path).
2. Optionally toggle *"Include test/spec directories"* and *"Scan for PII"*.
3. Click **Scan Now**.
4. Review results across the three tabs (search + sort + a detail pane showing the code snippet).
5. Click **Export Excel** or **Export HTML** to save a styled report.

### Command line

```
python code_scanner.py <project-path>                    # print summary
python excel_report.py <project-path> <output.xlsx>      # Excel with code snippets
python html_report.py <project-path> <output.html>       # self-contained HTML report
```

## Project layout

| File | Purpose |
|------|---------|
| `code_scanner.py` | Core AST-based dead-code + commented-code engine (scope-aware) |
| `pii_detector.py` | PII / secrets detection (regex + checksum + entropy) |
| `excel_report.py` | Styled `.xlsx` generator with code snippets |
| `html_report.py` | Self-contained `.html` report (tabs, search, sort, snippets) |
| `deadcode_gui.py` | Tkinter `ttk` desktop GUI |
| `dead_code_scanner_ast.py` | Original standalone scanner (kept for reference) |

## Excel report sheets

1. **Overview** — metrics, dead-code-by-kind/language, PII-by-category.
2. **Dead Code** — language/kind/name/file/line/refs/confidence/reason + code snippet.
3. **Commented Code** — file/line/end-line/reason + snippet.
4. **PII Secrets** — category/masked-evidence/file/line/confidence/**severity**/details/**remediation**.

## Disclaimer

Results are **heuristic review candidates**, never automatic-deletion instructions.
Public/exported APIs, reflection, dependency injection, and dynamic dispatch may be
invisible to static analysis. Always review before refactoring.