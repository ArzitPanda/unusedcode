#!/usr/bin/env python3
"""
Dead Code Scanner — Desktop GUI (Tkinter / ttk).

A clean, industry-standard desktop app for scanning a source tree for:
  * Dead / unused code
  * Commented-out ("zombie") code
  * PII & secrets (Aadhaar, PAN, mobile, cards, emails, passwords, keys...)

Features:
  * Folder picker with drag-friendly path entry
  * Scan options (include tests / PII)
  * Tabbed results with sorting, filtering and live search
  * Summary dashboard
  * One-click Excel export (with code snippets + styling)
  * Scanning runs in a background thread so the UI stays responsive
"""

from __future__ import annotations

import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from code_scanner import ScanCancelled, ScanResult, scan_project
from excel_report import generate_excel
from html_report import generate_html


class DeadCodeGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.result: ScanResult | None = None
        self.scan_thread: threading.Thread | None = None
        self.cancel_event: threading.Event | None = None

        self._configure_window()
        self._build_styles()
        self._build_header()
        self._build_controls()
        self._build_summary()
        self._build_tabs()
        self._build_logs()
        self._build_statusbar()

    # ------------------------------------------------------------------ #
    # Window / styles
    # ------------------------------------------------------------------ #
    def _configure_window(self) -> None:
        self.root.title("Dead Code Scanner — Code Quality & Compliance")
        self.root.geometry("1240x820")
        self.root.minsize(980, 640)
        self.root.configure(bg="#f4f6f9")

    def _build_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("App.TFrame", background="#f4f6f9")
        style.configure("Card.TFrame", background="#ffffff", relief="flat")

        style.configure("Brand.TLabel", background="#1f4e79",
                        foreground="#ffffff", font=("Segoe UI", 15, "bold"))
        style.configure("Sub.TLabel", background="#1f4e79",
                        foreground="#bcd7f0", font=("Segoe UI", 9))
        style.configure("H.TLabel", background="#ffffff",
                        foreground="#1f4e79", font=("Segoe UI", 11, "bold"))
        style.configure("TLabel", background="#f4f6f9",
                        foreground="#333333", font=("Segoe UI", 10))

        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"),
                        padding=(18, 8))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 6))

        style.configure("Treeview", font=("Segoe UI", 9), rowheight=24,
                        borderwidth=0)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"),
                        background="#2e75b6", foreground="#ffffff", padding=6)
        style.map("Treeview.Heading",
                  background=[("active", "#1f4e79")])
        style.map("Treeview",
                  background=[("selected", "#2e75b6")],
                  foreground=[("selected", "#ffffff")])

        # Metric card styles
        style.configure("Metric.TLabel", background="#ffffff",
                        font=("Segoe UI", 22, "bold"))
        style.configure("MetricCaption.TLabel", background="#ffffff",
                        foreground="#777777", font=("Segoe UI", 9))

        # Tag colours for confidence / severity
        self._tree_tags()

    def _tree_tags(self) -> None:
        for tree_name in ("dead", "comment", "pii"):
            tw = getattr(self, f"_{tree_name}_tree", None)
            if tw is None:
                continue

    def _build_header(self) -> None:
        bar = tk.Frame(self.root, bg="#1f4e79", height=64)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        title = tk.Label(bar, text="Dead Code Scanner",
                         bg="#1f4e79", fg="#ffffff",
                         font=("Segoe UI", 15, "bold"))
        title.pack(side="left", padx=20, pady=8)
        sub = tk.Label(bar, text="Dead code · Commented code · PII & secrets",
                       bg="#1f4e79", fg="#bcd7f0", font=("Segoe UI", 9))
        sub.pack(side="left", pady=6, padx=(0, 20))

    def _build_controls(self) -> None:
        frame = ttk.Frame(self.root, style="App.TFrame", padding=(16, 12))
        frame.pack(fill="x")

        row = ttk.Frame(frame, style="App.TFrame")
        row.pack(fill="x")

        ttk.Label(row, text="Project / Repository folder:").pack(side="left")
        self.path_var = tk.StringVar()
        entry = ttk.Entry(row, textvariable=self.path_var, width=70)
        entry.pack(side="left", padx=(8, 4), fill="x", expand=True)

        browse = ttk.Button(row, text="Browse…", command=self._browse)
        browse.pack(side="left", padx=4)

        opts = ttk.Frame(frame, style="App.TFrame")
        opts.pack(fill="x", pady=(10, 0))

        self.include_tests_var = tk.BooleanVar(value=False)
        self.scan_dead_var = tk.BooleanVar(value=True)
        self.scan_comment_var = tk.BooleanVar(value=True)
        self.scan_pii_var = tk.BooleanVar(value=True)
        self.mask_pii_var = tk.BooleanVar(value=True)

        ttk.Checkbutton(opts, text="Include test/spec directories",
                        variable=self.include_tests_var).pack(side="left")

        # Scan-category group
        ttk.Label(opts, text="Scan:").pack(side="left", padx=(20, 4))
        ttk.Checkbutton(opts, text="Dead code",
                        variable=self.scan_dead_var).pack(side="left", padx=4)
        ttk.Checkbutton(opts, text="Commented code",
                        variable=self.scan_comment_var).pack(side="left", padx=4)
        ttk.Checkbutton(opts, text="PII / secrets",
                        variable=self.scan_pii_var).pack(side="left", padx=4)
        ttk.Checkbutton(opts, text="Mask PII values",
                        variable=self.mask_pii_var).pack(side="left", padx=(16, 4))

        self.scan_btn = ttk.Button(frame, text="▶  Scan Now",
                                   style="Accent.TButton", command=self._start_scan)
        self.scan_btn.pack(side="right")
        self.cancel_btn = ttk.Button(frame, text="Stop", command=self._cancel_scan,
                                     state="disabled")
        self.cancel_btn.pack(side="right", padx=6)
        self.html_btn = ttk.Button(frame, text="Export HTML",
                                   command=self._export_html, state="disabled")
        self.html_btn.pack(side="right", padx=6)
        self.export_btn = ttk.Button(frame, text="Export Excel",
                                     command=self._export_excel, state="disabled")
        self.export_btn.pack(side="right", padx=6)

    def _build_summary(self) -> None:
        card_row = ttk.Frame(self.root, style="App.TFrame", padding=(16, 0))
        card_row.pack(fill="x")

        self.metric_labels: dict[str, tk.Label] = {}
        metrics = [
            ("files", "Files Scanned", "#1f4e79"),
            ("decl", "Declarations", "#2e75b6"),
            ("dead", "Dead Code", "#c0392b"),
            ("comment", "Commented Code", "#b9770e"),
            ("pii", "PII / Secrets", "#8e44ad"),
        ]
        for key, caption, color in metrics:
            card = tk.Frame(card_row, bg="#ffffff", relief="flat",
                            highlightthickness=1, highlightbackground="#e3e8ee")
            card.pack(side="left", fill="x", expand=True, padx=6, pady=8)
            value = tk.Label(card, text="—", font=("Segoe UI", 22, "bold"),
                             fg=color, bg="#ffffff")
            value.pack(anchor="w", padx=16, pady=(10, 0))
            cap = tk.Label(card, text=caption, font=("Segoe UI", 9),
                           fg="#777777", bg="#ffffff")
            cap.pack(anchor="w", padx=16, pady=(0, 10))
            self.metric_labels[key] = value

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(4, 8))

        self._dead_tab = self._make_list_tab(
            "Dead Code",
            ["Language", "Kind", "Name", "File:Line", "Refs", "Confidence"],
        )
        self._comment_tab = self._make_list_tab(
            "Commented Code",
            ["File", "Line", "End Line", "Reason"],
        )
        self._pii_tab = self._make_list_tab(
            "PII / Secrets",
            ["Category", "Evidence", "File:Line", "Confidence", "Severity",
             "Details"],
        )

        # Right-hand detail pane within each tab
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    def _make_list_tab(self, title: str, columns: list[str]) -> ttk.Frame:
        tab = ttk.Frame(self.notebook, style="App.TFrame", padding=10)
        self.notebook.add(tab, text=f"  {title}  ")

        # toolbar
        toolbar = ttk.Frame(tab, style="App.TFrame")
        toolbar.pack(fill="x", pady=(0, 6))

        ttk.Label(toolbar, text="Search:").pack(side="left")
        filter_var = tk.StringVar()
        filter_var.trace_add("write", lambda *a, v=filter_var, t=tab: self._filter_tree(t, v))
        search = ttk.Entry(toolbar, textvariable=filter_var, width=30)
        search.pack(side="left", padx=6)

        count_var = tk.StringVar(value="0 items")
        count = ttk.Label(toolbar, textvariable=count_var)
        count.pack(side="right")

        # main content: tree + detail panel
        content = ttk.Frame(tab, style="App.TFrame")
        content.pack(fill="both", expand=True)

        tree_frame = ttk.Frame(content, style="App.TFrame")
        tree_frame.pack(side="left", fill="both", expand=True)

        tree = ttk.Treeview(tree_frame, columns=columns, show="headings",
                            selectmode="extended")
        for col in columns:
            tree.heading(col, text=col, anchor="w")
        tree.pack(side="left", fill="both", expand=True)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        vsb.pack(side="right", fill="y")
        tree.configure(yscrollcommand=vsb.set)

        hsb = ttk.Scrollbar(tab, orient="horizontal", command=tree.xview)
        hsb.pack(fill="x")
        tree.configure(xscrollcommand=hsb.set)

        # detail panel
        detail = tk.Text(content, width=40, wrap="word", bg="#fbfcfd",
                         relief="flat", highlightthickness=1,
                         highlightbackground="#e3e8ee", padx=12, pady=12,
                         font=("Consolas", 9), state="disabled")
        detail.pack(side="right", fill="both", padx=(10, 0))

        # store references on the tab widget
        tab.tree = tree
        tab.filter_var = filter_var
        tab.count_var = count_var
        tab.detail = detail
        tab.columns = columns
        tab.rows = []          # list of (values, detail_text)
        tab.filtered_iid = None

        tree.bind("<<TreeviewSelect>>", lambda e, t=tab: self._show_detail(t))
        return tab

    def _build_logs(self) -> None:
        """Live log panel + progress bar + ETA readout."""
        panel = ttk.Frame(self.root, style="App.TFrame", padding=(16, 0))
        panel.pack(fill="x")

        header = ttk.Frame(panel, style="App.TFrame")
        header.pack(fill="x")
        ttk.Label(header, text="Activity Log", style="H.TLabel").pack(side="left")
        self.eta_var = tk.StringVar(value="")
        ttk.Label(header, textvariable=self.eta_var).pack(side="right")

        self.progress = ttk.Progressbar(panel, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(4, 4))

        # Scrollable log text widget
        log_frame = tk.Frame(panel, bg="#0f1720")
        log_frame.pack(fill="x")
        self.log_text = tk.Text(log_frame, height=6, wrap="none", state="disabled",
                                bg="#0f1720", fg="#d6e2f0", font=("Consolas", 9),
                                relief="flat", highlightthickness=0, padx=10, pady=6)
        log_sb = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_sb.set)
        self.log_text.pack(side="left", fill="x", expand=True)
        log_sb.pack(side="right", fill="y")

    def _log(self, message: str) -> None:
        """Append a timestamped line to the log panel (thread-safe via `after`)."""
        ts = datetime.now().strftime("%H:%M:%S")
        def _append() -> None:
            self.log_text.config(state="normal")
            self.log_text.insert("end", f"[{ts}] {message}\n")
            self.log_text.see("end")
            self.log_text.config(state="disabled")
        self.root.after(0, _append)

    def _update_progress(self, done: int, total: int) -> None:
        """Update the progress bar and estimate time-to-completion (thread-safe)."""
        def _set() -> None:
            now = time.monotonic()
            if total > 0 and done > 0:
                pct = min(100, int(done / total * 100))
                self.progress.config(value=pct)
                elapsed = now - self._scan_started_at
                if elapsed > 0:
                    rate = done / elapsed                       # files/sec
                    remaining = (total - done) / rate           # seconds
                    eta = self._fmt_eta(remaining)
                    self.eta_var.set(f"{done}/{total} files · ETA {eta}")
                else:
                    self.eta_var.set(f"{done}/{total} files")
            elif total > 0:
                self.progress.config(value=0)
                self.eta_var.set(f"0/{total} files")
        self.root.after(0, _set)

    @staticmethod
    def _fmt_eta(seconds: float) -> str:
        if seconds < 1:
            return "<1s"
        if seconds < 60:
            return f"{seconds:.0f}s"
        m, s = divmod(int(seconds), 60)
        if m < 60:
            return f"{m}m {s}s"
        h, m = divmod(m, 60)
        return f"{h}h {m}m"

    def _build_statusbar(self) -> None:
        self.status_var = tk.StringVar(value="Ready. Select a project folder to begin.")
        bar = ttk.Frame(self.root, style="App.TFrame", padding=(16, 4))
        bar.pack(fill="x", side="bottom")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left")

    # ------------------------------------------------------------------ #
    # Actions
    # ------------------------------------------------------------------ #
    def _browse(self) -> None:
        path = filedialog.askdirectory(title="Select project folder")
        if path:
            self.path_var.set(path)

    def _start_scan(self) -> None:
        path = self.path_var.get().strip()
        if not path:
            messagebox.showwarning("No folder", "Please select a project folder.")
            return
        root = Path(path).expanduser()
        if not root.is_dir():
            messagebox.showerror("Invalid folder", f"Not a directory:\n{root}")
            return

        self.scan_btn.config(state="disabled", text="⏳ Scanning…")
        self.export_btn.config(state="disabled")
        self.html_btn.config(state="disabled")
        self.cancel_btn.config(state="normal")
        self.status_var.set("Scanning…")
        self._log("Scan started.")
        self.progress.config(value=0)
        self.eta_var.set("")
        self._scan_started_at = time.monotonic()
        self.cancel_event = threading.Event()

        include_tests = self.include_tests_var.get()
        scan_dead = self.scan_dead_var.get()
        scan_comment = self.scan_comment_var.get()
        scan_pii = self.scan_pii_var.get()
        mask_pii = self.mask_pii_var.get()

        if not (scan_dead or scan_comment or scan_pii):
            messagebox.showwarning(
                "Nothing selected",
                "Select at least one scan category (dead code, commented code, or PII).")
            self.scan_btn.config(state="normal", text="▶  Scan Now")
            self.status_var.set("Ready.")
            return

        def on_progress(message: str, done: int, total: int) -> None:
            # Called from the worker thread; marshal to the UI thread.
            if message:
                self._log(message)
            self._update_progress(done, total)

        def worker() -> None:
            cancel_event = self.cancel_event
            try:
                result = scan_project(
                    root,
                    include_tests,
                    mask_pii=mask_pii,
                    scan_dead_code=scan_dead,
                    scan_commented=scan_comment,
                    scan_pii=scan_pii,
                    progress=on_progress,
                    cancel_event=cancel_event,
                )
            except ScanCancelled:
                self.root.after(0, self._scan_cancelled)
                return
            except Exception as exc:
                self.root.after(0, self._scan_error, exc)
                return
            self.root.after(0, self._scan_done, result)

        self.scan_thread = threading.Thread(target=worker, daemon=True)
        self.scan_thread.start()

    def _cancel_scan(self) -> None:
        """User pressed Stop: set the cancellation event; the worker will abort."""
        if self.cancel_event is not None:
            self.cancel_event.set()
        self.status_var.set("Cancelling…")
        self._log("Cancellation requested…")
        self.cancel_btn.config(state="disabled")

    def _scan_cancelled(self) -> None:
        self.scan_btn.config(state="normal", text="▶  Scan Now")
        self.cancel_btn.config(state="disabled")
        self.status_var.set("Scan cancelled.")
        self._log("Scan cancelled by user.")
        self.eta_var.set("Cancelled")

    def _scan_error(self, exc: Exception) -> None:
        self.scan_btn.config(state="normal", text="▶  Scan Now")
        self.cancel_btn.config(state="disabled")
        self.status_var.set("Scan failed.")
        self._log(f"ERROR: {exc}")
        messagebox.showerror("Scan error", str(exc))

    def _scan_done(self, result: ScanResult) -> None:
        self.result = result
        self.scan_btn.config(state="normal", text="▶  Scan Now")
        self.cancel_btn.config(state="disabled")
        if result.dead_code or result.commented_code or result.pii:
            self.export_btn.config(state="normal")
            self.html_btn.config(state="normal")
        elapsed = time.monotonic() - self._scan_started_at
        self.status_var.set(
            f"Done at {datetime.now().strftime('%H:%M:%S')} — "
            f"{result.files_scanned} files scanned in {self._fmt_eta(elapsed)}"
        )
        self.progress.config(value=100)
        self.eta_var.set(f"Completed in {self._fmt_eta(elapsed)}")
        self._log(
            f"Scan finished: {len(result.dead_code)} dead code, "
            f"{len(result.commented_code)} commented, "
            f"{len(result.pii)} PII findings."
        )
        self._populate(result)

    def _populate(self, result: ScanResult) -> None:
        # metrics
        self.metric_labels["files"].config(text=str(result.files_scanned))
        self.metric_labels["decl"].config(text=str(result.total_declarations))
        self.metric_labels["dead"].config(text=str(len(result.dead_code)))
        self.metric_labels["comment"].config(text=str(len(result.commented_code)))
        self.metric_labels["pii"].config(text=str(len(result.pii)))

        # Dead code tab
        rows = []
        for f in result.dead_code:
            rows.append((
                (f.language, f.kind, f.name, f"{f.file}:{f.line}",
                 str(f.references), f.confidence),
                self._detail_text(
                    "Dead Code", f.name, f.file, f.line, f.reason, f.snippet),
                f.confidence,
            ))
        self._fill_tree(self._dead_tab, rows)

        # Commented code tab
        rows = []
        for f in result.commented_code:
            rows.append((
                (f.file, str(f.line), str(f.end_line), f.reason),
                self._detail_text("Commented Code", "", f.file, f.line,
                                  f.reason, f.snippet),
                f.confidence,
            ))
        self._fill_tree(self._comment_tab, rows)

        # PII tab
        rows = []
        for f in result.pii:
            severity = getattr(f, "severity", "") or ""
            remediation = getattr(f, "remediation", "") or ""
            detail = f.details
            if remediation:
                detail = (detail + "\n\nRemediation: " + remediation).strip()
            rows.append((
                (f.category, f.evidence, f"{f.file}:{f.line}", f.confidence,
                 severity, f.details),
                self._detail_text("PII / Secret", f.category, f.file, f.line,
                                  detail, f.evidence),
                f.confidence,
            ))
        self._fill_tree(self._pii_tab, rows)

    def _detail_text(self, heading: str, name: str, file: str, line: int,
                     reason: str, snippet: str) -> str:
        parts = [f"{'='*48}",
                 f" {heading}".upper(),
                 f"{'='*48}", ""]
        if name:
            parts.append(f"Name:    {name}")
        parts.append(f"File:    {file}")
        parts.append(f"Line:    {line}")
        if reason:
            parts.append(f"\nReason:\n  {reason}")
        if snippet:
            parts.append(f"\nCode:\n{snippet}")
        return "\n".join(parts)

    def _fill_tree(self, tab: ttk.Frame, rows: list) -> None:
        tree = tab.tree
        tree.delete(*tree.get_children())
        tab.rows = rows

        # confidence tag colour mapping — create per tree
        tree.tag_configure("High", background="#fce4e4")
        tree.tag_configure("Medium", background="#fff4d6")
        tree.tag_configure("Low", background="#e7f4e7")

        for values, detail, confidence in rows:
            tags = (confidence,) if confidence in {"High", "Medium", "Low"} else ()
            tree.insert("", "end", values=values, tags=tags)

        # auto-size columns to content (approximate)
        for i, col in enumerate(tab.columns):
            maxlen = max([len(str(v[i])) for v, _, _ in rows] or [0])
            maxlen = max(maxlen, len(col)) + 4
            tree.column(col, width=min(maxlen * 9, 320), anchor="w")

        tab.count_var.set(f"{len(rows)} items")
        tab.filtered_iid = None

    def _filter_tree(self, tab: ttk.Frame, query: str) -> None:
        tree = tab.tree
        q = query.lower().strip()
        tree.delete(*tree.get_children())
        matched = 0
        for values, detail, confidence in tab.rows:
            haystack = " ".join(str(v) for v in values).lower()
            if q in haystack or q in detail.lower():
                tags = (confidence,) if confidence in {"High", "Medium", "Low"} else ()
                tree.insert("", "end", values=values, tags=tags)
                matched += 1
        tab.count_var.set(f"{matched} / {len(tab.rows)} items")

    def _show_detail(self, tab: ttk.Frame) -> None:
        selection = tab.tree.selection()
        if not selection:
            return
        iid = selection[0]
        # map iid to index; store index in tree item id
        values = tab.tree.item(iid, "values")
        # find matching row
        for vals, detail, _ in tab.rows:
            if tuple(str(v) for v in vals) == tuple(values):
                tab.detail.config(state="normal")
                tab.detail.delete("1.0", "end")
                tab.detail.insert("1.0", detail)
                tab.detail.config(state="disabled")
                break

    def _on_tab_changed(self, event) -> None:
        pass

    def _export_excel(self) -> None:
        if self.result is None:
            return
        path_str = filedialog.asksaveasfilename(
            title="Save Excel report",
            defaultextension=".xlsx",
            initialfile=f"dead_code_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
        )
        if not path_str:
            return
        try:
            out = generate_excel(self.result, Path(path_str),
                                 self.path_var.get())
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        self.status_var.set(f"Report saved: {out}")
        messagebox.showinfo("Export complete", f"Report saved to:\n{out}")

    def _export_html(self) -> None:
        if self.result is None:
            return
        path_str = filedialog.asksaveasfilename(
            title="Save HTML report",
            defaultextension=".html",
            initialfile=f"dead_code_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
            filetypes=[("HTML Report", "*.html")],
        )
        if not path_str:
            return
        try:
            out = generate_html(self.result, Path(path_str),
                                self.path_var.get())
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        self.status_var.set(f"Report saved: {out}")
        messagebox.showinfo("Export complete", f"Report saved to:\n{out}")


def main() -> None:
    root = tk.Tk()
    DeadCodeGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()