#!/usr/bin/env python3
"""
AST-based dead-code candidate scanner for Java / Maven and
React / Angular (JavaScript, TypeScript, TSX), plus Ruby.

Requires:
    python -m pip install tree-sitter-language-pack

Usage:
    python dead_code_scanner_ast.py /path/to/project
    python dead_code_scanner_ast.py /path/to/project --output reports/dead_code
    python dead_code_scanner_ast.py /path/to/project --include-tests
    python dead_code_scanner_ast.py /path/to/project --include-private
    python dead_code_scanner_ast.py /path/to/project --html
    python dead_code_scanner_ast.py /path/to/project --fail-under 3

The scanner uses Tree-sitter ASTs to find declarations and identifier references.
It is conservative: framework entry points, reflection, dependency injection,
dynamic dispatch, metaprogramming and external callers may not be visible.
Treat findings as review candidates, never as automatic deletion instructions.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

try:
    from tree_sitter import Parser as _TreeSitterParser, Language  # type: ignore
    from tree_sitter_language_pack import get_language as _get_language

    _HAVE_PACK = True
except ImportError:  # pragma: no cover
    _HAVE_PACK = False

    def _get_language(name: str) -> Any:  # type: ignore
        raise ImportError("tree-sitter-language-pack not installed")

    class _TreeSitterParser:  # type: ignore
        pass


LANGUAGES = {
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".rb": "ruby",
}

SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "vendor", "build", "dist",
    "target", "out", ".idea", ".vscode", ".bundle", ".gradle",
    "__pycache__", "coverage", ".next", ".turbo", ".venv", "venv",
    ".angular", "coverage", "storybook-static", "stats.html",
}

TEST_DIRS = {"test", "tests", "spec", "specs", "__tests__", "e2e"}

# Framework annotations that mark a class/method/field as an *external* entry
# point (discovered by the runtime via reflection/DI, with no direct call site
# in the scanned source). Symbols annotated with these are treated as known
# live, not dead.
SPRING_TYPE_ANNOTATIONS = {
    "RestController", "Controller", "Service", "Repository", "Component",
    "Configuration", "Bean", "ControllerAdvice", "RestControllerAdvice",
    "ConfigurationProperties", "Mapper", "Entity", "Document", "Table",
}

SPRING_METHOD_ANNOTATIONS = {
    "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
    "RequestMapping", "Bean", "EventListener", "Scheduled", "Transactional",
    "ResponseBody", "RequestBody", "Autowired", "PostConstruct", "PreDestroy",
    "Cacheable", "CacheEvict", "CachePut", "Async", "Value",
}

JAXRS_ANNOTATIONS = {
    "Path", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
    "Produces", "Consumes",
}

TEST_ANNOTATIONS = {"Test", "BeforeEach", "AfterEach", "BeforeAll", "AfterAll",
                    "ParameterizedTest", "TestFactory", "Disabled"}

ANGULAR_DECORATORS = {
    "Component", "Directive", "Pipe", "Injectable", "NgModule", "Input",
    "Output", "ViewChild", "HostListener", "HostBinding",
}

REACT_HOOKS = {"useState", "useEffect", "useCallback", "useMemo", "useRef",
               "useContext", "useReducer", "useLayoutEffect"}


@dataclass
class Symbol:
    language: str
    kind: str
    name: str
    file: str
    line: int
    exported_or_public: bool = False
    scope: str = ""

    @property
    def key(self) -> tuple:
        return (self.file, self.kind, self.name, self.line)


@dataclass
class Finding:
    language: str
    kind: str
    name: str
    file: str
    line: int
    references: int
    confidence: str
    reason: str


def node_text(node: Any, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def walk(node: Any) -> Iterable[Any]:
    """Iterative AST traversal."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def identifier_name(node: Any, source: bytes) -> str | None:
    if node is None:
        return None
    value = node_text(node, source).strip()
    if value and (value[0].isalpha() or value[0] in "_$") and all(
        ch.isalnum() or ch in "_$" for ch in value
    ):
        return value
    return None


RECORD_DECL_TYPES = {
    "java": {
        "class_declaration", "interface_declaration", "enum_declaration",
        "record_declaration", "annotation_type_declaration",
    },
    "javascript": {"class_declaration"},
    "typescript": {"class_declaration"},
    "tsx": {"class_declaration"},
}

FUNCTION_DECL_TYPES = {
    "java": {"method_declaration", "constructor_declaration"},
    "javascript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "typescript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "tsx": {"function_declaration", "generator_function_declaration", "method_definition"},
}

VARIABLE_DECLARATOR_TYPES = {
    "javascript": "variable_declarator",
    "typescript": "variable_declarator",
    "tsx": "variable_declarator",
}


def get_modifiers(node: Any, source: bytes) -> set[str]:
    """Extract Java modifiers (public/protected/private/static) from a node."""
    mods_node = node.child_by_field_name("modifiers")
    if mods_node is None:
        for child in node.children:
            if child.type == "modifiers":
                mods_node = child
                break
    if mods_node is None:
        return set()
    text = node_text(mods_node, source)
    return set(text.split()) & {"public", "protected", "private", "static"}


def is_exported(node: Any, source: bytes) -> bool:
    """True if a JS/TS declaration is exported (export statement or modifier)."""
    parent = node.parent
    # export_statement wraps the declaration.
    while parent is not None:
        if parent.type == "export_statement":
            return True
        # Stop at the enclosing declaration body edge (methods/vars inside a
        # class/function are not themselves exported).
        if parent.type in {"class_declaration", "function_declaration",
                           "arrow_function", "function_expression",
                           "program", "lexical_declaration", "variable_declaration",
                           "compilation_unit", "module"}:
            # For variable_declarator, the export lives on its statement parent.
            if parent.type in {"program", "module", "compilation_unit",
                               "class_declaration", "function_declaration"}:
                break
        parent = parent.parent
    # `export` modifier on the declaration itself.
    for child in node.children:
        if child.type in {"export", "modifiers"} and "export" in node_text(child, source):
            return True
    return False


def declaration_symbols(root: Any, source: bytes, language: str, relpath: str) -> list[Symbol]:
    symbols: list[Symbol] = []
    for node in walk(root):
        typ = node.type

        # --- Java & JS/TS class-like declarations ---
        if typ in RECORD_DECL_TYPES.get(language, set()):
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                public = False
                if language == "java":
                    mods = get_modifiers(node, source)
                    public = bool(mods & {"public", "protected"})
                else:
                    public = is_exported(node, source)
                kind = {
                    "class_declaration": "class",
                    "interface_declaration": "interface",
                    "enum_declaration": "enum",
                    "record_declaration": "record",
                    "annotation_type_declaration": "annotation",
                }.get(typ, "declaration")
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public))

        # --- Java methods / constructors ---
        if language == "java" and typ in FUNCTION_DECL_TYPES["java"]:
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                mods = get_modifiers(node, source)
                public = bool(mods & {"public", "protected"})
                kind = "constructor" if typ == "constructor_declaration" else "method"
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public))

        # --- JS/TS function declarations ---
        if language in FUNCTION_DECL_TYPES and typ in FUNCTION_DECL_TYPES[language] and language != "java":
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                public = is_exported(node, source)
                symbols.append(Symbol(language, "function" if "function" in typ else "method", name, relpath, node.start_point.row + 1, public))

        # --- JS/TS variable declarators (const/let/var / arrow functions) ---
        if typ == VARIABLE_DECLARATOR_TYPES.get(language):
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                value_node = node.child_by_field_name("value")
                kind = "function" if value_node and value_node.type in {
                    "arrow_function", "function_expression", "generator_function"
                } else "variable"
                public = is_exported(node, source)
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public))

        # --- Java fields ---
        if language == "java" and typ == "variable_declarator":
            parent = node.parent
            if parent and parent.type == "field_declaration":
                name_node = node.child_by_field_name("name")
                name = identifier_name(name_node, source)
                if name:
                    mods = get_modifiers(parent, source)
                    public = bool(mods & {"public", "protected"})
                    symbols.append(Symbol(language, "field", name, relpath, node.start_point.row + 1, public))

        # --- Ruby class/module/method/constant ---
        if language == "ruby":
            if typ in {"class", "module", "method", "singleton_method"}:
                name_node = node.child_by_field_name("name")
                name = identifier_name(name_node, source)
                if name:
                    public = typ in {"class", "module"}
                    kind = {"class": "class", "module": "module", "method": "method", "singleton_method": "method"}[typ]
                    symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public))
            elif typ == "assignment":
                left = node.child_by_field_name("left")
                if left and left.type == "constant":
                    name = node_text(left, source).strip()
                    if name:
                        symbols.append(Symbol(language, "constant", name, relpath, node.start_point.row + 1, True))

    # De-duplicate symbols found by overlapping grammar paths.
    unique: dict[tuple, Symbol] = {}
    for symbol in symbols:
        unique[symbol.key] = symbol
    return list(unique.values())


def identifier_references(root: Any, source: bytes, language: str) -> Counter[str]:
    refs: Counter[str] = Counter()
    for node in walk(root):
        if node.child_count != 0:
            continue
        if node.type in {
            "identifier", "type_identifier", "property_identifier",
            "shorthand_property_identifier", "constant", "field_identifier",
            "scoped_identifier", "member_expression",
        }:
            value = node_text(node, source).strip()
            if value:
                refs[value.split("::")[-1].split(".")[-1]] += 1
    return refs


def collect_imports(root: Any, source: bytes, language: str) -> list[tuple[str, int]]:
    """Return [(imported_symbol_name, line, source_ref_str)] for a file's imports.

    Works for:
      * Java `import com.foo.Bar;`          -> "Bar"
      * JS/TS `import { x, y as z } ...`    -> "x", "y"
      * JS/TS `import Foo from ...`         -> "Foo"
      * JS/TS `import * as ns from ...`     -> "ns"
    """
    imports: list[tuple[str, int]] = []
    for node in walk(root):
        if language == "java" and node.type == "import_declaration":
            # `import ... Bar ;` -> last identifier before `;`
            last_id = None
            for child in node.children:
                if child.type in {"identifier", "type_identifier", "scoped_identifier"}:
                    last_id = child
            if last_id is not None:
                txt = node_text(last_id, source).split(".")[-1]
                star = "*" in node_text(node, source)
                if txt and not star:
                    imports.append((txt, node.start_point.row + 1))
        elif language in {"javascript", "typescript", "tsx"}:
            if node.type == "import_clause":
                txt = node_text(node, source)
                line = node.start_point.row + 1
                # default import
                if txt and not txt.startswith("{"):
                    first = txt.split()[0] if txt.split() else ""
                    first = first.rstrip(",")
                    if first and first not in {"*", "type", "from"}:
                        imports.append((first, line))
                # named imports inside braces
                for part in txt.split("{")[1:]:
                    for tok in part.split("}")[0].split(","):
                        tok = tok.strip()
                        if tok and "type " in tok:
                            tok = tok.replace("type ", "", 1).strip()
                        if tok:
                            # handle `as alias`
                            name = tok.split(" as ")[-1].strip()
                            if name:
                                imports.append((name, line))
    return imports


def detect_unused_imports(root: Any, source: bytes, language: str, relpath: str,
                          global_refs: Counter[str]) -> list[Finding]:
    """Flag imports whose *local* name is never referenced after import.

    Uses per-file reference counting: an imported binding is used if its name
    appears in the same file outside the import statement itself.
    """
    findings: list[Finding] = []
    imports = collect_imports(root, source, language)
    if not imports:
        return findings

    IMPORT_TYPES = {"import_declaration", "import_statement", "import_clause",
                    "import_specifier", "named_imports"}

    used: Counter[str] = Counter()
    for node in walk(root):
        if node.child_count != 0:
            continue
        if node.type not in {
            "identifier", "type_identifier", "property_identifier",
            "shorthand_property_identifier", "constant", "field_identifier",
            "scoped_identifier",
        }:
            continue
        value = node_text(node, source).strip()
        if not value:
            continue
        # Skip identifiers that belong to the import statements themselves.
        cur = node.parent
        inside_import = False
        while cur is not None:
            if cur.type in IMPORT_TYPES:
                inside_import = True
                break
            if cur.type in {"program", "module", "compilation_unit", "class_body"}:
                break
            cur = cur.parent
        if inside_import:
            continue
        used[value.split(".")[-1]] += 1

    for name, line in imports:
        if used[name] == 0:
            findings.append(Finding(
                language=language,
                kind="import",
                name=name,
                file=relpath,
                line=line,
                references=0,
                confidence="Medium",
                reason="Imported name is never referenced in this file.",
            ))
    return findings


def is_likely_entry_point(symbol: Symbol) -> bool:
    name = symbol.name
    if symbol.language == "java":
        return name == "main"
    if symbol.language in {"javascript", "typescript", "tsx"}:
        return name in {"main", "default"} or name in REACT_HOOKS
    if symbol.language == "ruby":
        return name in {"initialize", "method_missing", "respond_to_missing?"}
    return False


def collect_framework_symbols(root: Any, source: bytes, language: str) -> set[str]:
    """Return names that a framework resolves at runtime without a static call site.

    Covers:
      * Java: Spring stereotype/mapping annotations (@RestController, @GetMapping,
        @Bean, @EventListener, @Scheduled, @Transactional, @Autowired ...), JAX-RS
        (@Path/@GET/...), and JUnit-style test annotations.
      * Angular: class decorators (@Component/@Injectable/@Pipe/...) and member
        decorators (@Input/@Output/@ViewChild/...), which the DI/compiler wires up.
    Symbols whose name appears here are considered live entry points.
    """
    managed: set[str] = set()

    def annotations_on(node: Any) -> str:
        """Return concatenated annotation/decorator text decorating `node`."""
        parts: list[str] = []
        mods_node = node.child_by_field_name("modifiers")
        if mods_node is None:
            # Fall back to a positional `modifiers` child (some grammar versions
            # do not name this field).
            for child in node.children:
                if child.type == "modifiers":
                    mods_node = child
                    break
        if mods_node is not None:
            parts.append(node_text(mods_node, source))
        dec_node = node.child_by_field_name("decorator")
        if dec_node is not None:
            parts.append(node_text(dec_node, source))
        return " ".join(parts)

    if language == "java":
        for node in walk(root):
            typ = node.type
            if typ in {
                "class_declaration", "interface_declaration", "enum_declaration",
                "record_declaration", "annotation_type_declaration",
                "method_declaration", "constructor_declaration", "field_declaration",
            }:
                txt = annotations_on(node)
                if any(n in txt for n in (SPRING_TYPE_ANNOTATIONS | SPRING_METHOD_ANNOTATIONS
                                          | JAXRS_ANNOTATIONS | TEST_ANNOTATIONS)):
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        nm = identifier_name(name_node, source)
                        if nm:
                            managed.add(nm)
                    if typ == "field_declaration":
                        for child in node.children:
                            if child.type == "variable_declarator":
                                n = identifier_name(child.child_by_field_name("name"), source)
                                if n:
                                    managed.add(n)

    elif language in {"javascript", "typescript", "tsx"}:
        # Angular/Known decorators appear as `decorator` children of the
        # declaration or its enclosing export_statement.
        for node in walk(root):
            if node.type == "decorator":
                txt = node_text(node, source)
                if any(n in txt for n in ANGULAR_DECORATORS):
                    # Associate with following class/field/property name.
                    parent = node.parent
                    if parent is not None:
                        name_node = parent.child_by_field_name("name")
                        if name_node is not None and identifier_name(name_node, source):
                            managed.add(identifier_name(name_node, source))
                        else:
                            # For export_statement wrapping a class, find the class.
                            for child in parent.children:
                                if child.type in {"class_declaration", "method_definition",
                                                  "public_field_definition"}:
                                    n = child.child_by_field_name("name")
                                    if n is not None and identifier_name(n, source):
                                        managed.add(identifier_name(n, source))

    return managed


def scan(root_dir: Path, include_tests: bool) -> tuple[list[Finding], int]:
    all_symbols: list[Symbol] = []
    global_refs: Counter[str] = Counter()
    framework_symbols: set[str] = set()
    import_findings: list[Finding] = []
    files_scanned = 0

    parser_cache: dict[str, Any] = {}

    def get_parser_for(language: str) -> Any:
        if language not in parser_cache:
            lang = _get_language(language)
            parser = _TreeSitterParser(lang)
            parser_cache[language] = parser
        return parser_cache[language]

    for path in root_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not include_tests and any(part.lower() in TEST_DIRS for part in path.parts):
            continue

        language = LANGUAGES.get(path.suffix.lower())
        if not language:
            continue

        try:
            source = path.read_bytes()
            parser = get_parser_for(language)
            tree = parser.parse(source)
        except Exception as exc:
            print(f"Warning: could not parse {path}: {exc}", file=sys.stderr)
            continue

        files_scanned += 1
        relpath = str(path.relative_to(root_dir))
        all_symbols.extend(declaration_symbols(tree.root_node, source, language, relpath))
        global_refs.update(identifier_references(tree.root_node, source, language))
        framework_symbols.update(collect_framework_symbols(tree.root_node, source, language))
        import_findings.extend(
            detect_unused_imports(tree.root_node, source, language, relpath, global_refs)
        )

    definitions_by_name: Counter[str] = Counter(s.name for s in all_symbols)
    findings: list[Finding] = []

    for symbol in all_symbols:
        if symbol.name in framework_symbols:
            continue
        occurrences = global_refs[symbol.name]
        refs = max(0, occurrences - definitions_by_name[symbol.name])
        if refs > 0 or is_likely_entry_point(symbol):
            continue

        if symbol.exported_or_public:
            confidence = "Low"
        elif symbol.kind in {"function", "method", "class", "module", "interface", "enum", "record"}:
            confidence = "Medium"
        else:
            confidence = "Low"

        reason = "No matching identifier references found across parsed source files."
        if symbol.exported_or_public:
            reason += " Public/exported API: may be consumed externally (library/API surface)."
        if symbol.kind in {"class", "module", "interface", "enum", "record"}:
            reason += " External use, reflection or framework discovery may be invisible."
        elif symbol.kind in {"method", "function"}:
            reason += " Dynamic calls, callbacks or framework hooks may be invisible."
        else:
            reason += " Check generated code and language-specific runtime behavior."

        findings.append(Finding(
            language=symbol.language,
            kind=symbol.kind,
            name=symbol.name,
            file=symbol.file,
            line=symbol.line,
            references=refs,
            confidence=confidence,
            reason=reason,
        ))

    findings.sort(key=lambda f: (f.language, f.file, f.line, f.name))
    findings.extend(import_findings)
    findings.sort(key=lambda f: (f.language, f.file, f.line, f.name))
    return findings, files_scanned


def write_reports(findings: list[Finding], output_base: Path, write_html: bool) -> tuple[Path, ...]:
    json_path = output_base.with_suffix(".json")
    csv_path = output_base.with_suffix(".csv")
    json_path.parent.mkdir(parents=True, exist_ok=True)

    records = [asdict(item) for item in findings]

    json_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(Finding.__dataclass_fields__))
        writer.writeheader()
        writer.writerows(records)

    written = (json_path, csv_path)

    if write_html:
        html_path = output_base.with_suffix(".html")
        by_lang = defaultdict(list)
        for item in findings:
            by_lang[item.language].append(item)

        rows = []
        for item in findings:
            rows.append(
                f"<tr><td>{item.language}</td><td>{item.kind}</td>"
                f"<td><a href='{item.file}#L{item.line}'>{item.file}:{item.line}</a></td>"
                f"<td>{item.confidence}</td><td>{item.references}</td></tr>"
            )

        by_lang_html = "".join(
            f"<li>{lang}: {len(items)}</li>"
            for lang, items in sorted(by_lang.items())
        )

        html = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Dead Code Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}
h1{{font-size:1.5rem}} table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:.9rem}}
th{{background:#f4f4f4}} tr:nth-child(even){{background:#fafafa}}
</style></head><body>
<h1>Dead Code Report</h1>
<p>Total potential unused declarations: {len(findings)}</p>
<ul>{by_lang_html}</ul>
<table><thead><tr><th>Language</th><th>Kind</th><th>Location</th><th>Confidence</th><th>References</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""
        html_path.write_text(html, encoding="utf-8")
        written += (html_path,)

    return written


def main() -> int:
    parser = argparse.ArgumentParser(
        description="AST-based unused declaration candidate scanner for Java/Maven, React/Angular and Ruby."
    )
    parser.add_argument("project_path", help="Project/repository root directory")
    parser.add_argument("--output", default="dead_code_report",
                        help="Output path without extension (default: dead_code_report)")
    parser.add_argument("--include-tests", action="store_true",
                        help="Include test/spec directories")
    parser.add_argument("--html", action="store_true",
                        help="Additionally write an HTML report")
    parser.add_argument("--fail-under", type=int, default=0,
                        help="Exit non-zero if findings exceed this count (for CI)")
    args = parser.parse_args()

    if not _HAVE_PACK:
        print(
            "Missing dependency. Install it with:\n"
            "  python -m pip install tree-sitter-language-pack",
            file=sys.stderr,
        )
        return 2

    root_dir = Path(args.project_path).expanduser().resolve()
    if not root_dir.is_dir():
        print(f"Error: not a directory: {root_dir}", file=sys.stderr)
        return 2

    findings, files_scanned = scan(root_dir, args.include_tests)
    output_base = Path(args.output).expanduser().resolve()
    written = write_reports(findings, output_base, args.html)

    print(f"Scanned files: {files_scanned}")
    print(f"Potential unused declarations: {len(findings)}")
    for path in written:
        print(f"Report: {path}")

    if findings:
        print("\nFindings:")
        for item in findings:
            print(f"  [{item.confidence}] {item.language} {item.kind} "
                   f"{item.name} -> {item.file}:{item.line}")
    else:
        print("\nNo potential unused declarations found.")

    print("\nReminder: AST-based results are still heuristic. Review before deletion.")

    if args.fail_under and len(findings) > args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
