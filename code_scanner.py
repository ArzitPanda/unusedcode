#!/usr/bin/env python3
"""
Unified source-code scanner library.

Detects, conservatively and heuristically:
  1. Dead / unused code (declarations + unused imports) via Tree-sitter ASTs.
  2. Commented-out ("zombie") code blocks.
  3. PII & secrets (delegated to pii_detector).

Designed to be imported by both a CLI and a GUI. It reuses the analysis logic
of the original `dead_code_scanner_ast.py` and extends it with snippet capture,
commented-code detection and a structured result model.
"""

from __future__ import annotations

import os
import sys
import threading
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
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


from pii_detector import detect_pii, PiiFinding

LANGUAGES = {
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".rb": "ruby",
    ".py": "python",
    ".go": "go",
}

# Also scan these for PII (not necessarily AST-parsed).
PII_EXTRA_SUFFIXES = {
    ".yml", ".yaml", ".json", ".xml", ".properties", ".env", ".conf",
    ".config", ".ini", ".toml", ".sql", ".sh", ".ps1", ".kt", ".cs",
    ".php", ".c", ".h", ".cpp", ".hpp", ".swift", ".md", ".txt",
    ".jsp", ".jspx", ".tag", ".jspf",  # Java server pages (embedded code)
    ".html", ".htm", ".css",          # web assets (may embed secrets)
}

# Individual filenames that are build/dependency metadata — never scanned.
SKIP_FILENAMES = {
    "ivy.xml", "ivysettings.xml", "build.xml", "build.gradle",
    ".classpath", ".project", "pom.xml", "settings.gradle",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
}

TEXT_SUFFIXES = set(LANGUAGES.keys()) | PII_EXTRA_SUFFIXES

# Directories that contain third-party / generated / dependency files and must
# NEVER be scanned. These are vendor code, virtualenvs, package caches and build
# output — not first-party source the developer owns.
SKIP_DIRS = {
    # VCS
    ".git", ".svn", ".hg",
    # JS/TS dependency & build
    "node_modules", ".next", ".nuxt", ".turbo", ".angular", "bower_components",
    ".yarn", "vendor", "dist", "build", "out", "coverage", "storybook-static",
    # Python dependency & cache
    "__pycache__", ".venv", "venv", "env", ".env", "site-packages",
    ".eggs", "*.egg-info", ".tox", ".nox", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".pytype", "pip-wheel-metadata",
    # JVM / Maven / Gradle / Ivy build & dependency output
    "target", ".gradle", ".mvn", "gradle", "classes", "ivy-lib", "libs",
    # Eclipse project metadata (do not scan IDE settings)
    ".settings", ".metadata",
    # .NET / C#
    "bin", "obj", "packages",
    # Go
    ".glide",
    # Ruby
    ".bundle",
    # IDEs / editors
    ".idea", ".vscode", ".vs",
    # Misc tooling
    "stats.html",
}

TEST_DIRS = {"test", "tests", "spec", "specs", "__tests__", "e2e"}

# Framework annotations / decorators marking external entry points.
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

# Java EE / Jakarta Servlet lifecycle methods — invoked by the servlet container
# (not by direct call sites), so they must never be reported as dead code.
SERVLET_METHODS = {
    "doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions", "doTrace",
    "service", "init", "destroy",
}

SERVLET_ANNOTATIONS = {
    "WebServlet", "WebFilter", "WebListener", "WebInitParam", "MultipartConfig",
}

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
class DeadCodeFinding:
    language: str
    kind: str
    name: str
    file: str
    line: int
    snippet: str
    references: int
    confidence: str
    reason: str


@dataclass
class CommentedCodeFinding:
    file: str
    line: int
    end_line: int
    snippet: str
    reason: str
    confidence: str = "Medium"


@dataclass
class ScanResult:
    dead_code: list[DeadCodeFinding]
    commented_code: list[CommentedCodeFinding]
    pii: list[PiiFinding]
    files_scanned: int
    total_declarations: int = 0


class ScanCancelled(Exception):
    """Raised internally when the user cancels an in-progress scan."""
    pass


# --------------------------------------------------------------------------- #
# AST helpers (ported from the original scanner)
# --------------------------------------------------------------------------- #
def node_text(node: Any, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def walk(node: Any) -> Iterable[Any]:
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


def get_modifiers(node: Any, source: bytes) -> set[str]:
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
    parent = node.parent
    while parent is not None:
        if parent.type == "export_statement":
            return True
        if parent.type in {"class_declaration", "function_declaration",
                           "arrow_function", "function_expression",
                           "program", "lexical_declaration", "variable_declaration",
                           "compilation_unit", "module"}:
            if parent.type in {"program", "module", "compilation_unit",
                               "class_declaration", "function_declaration"}:
                break
        parent = parent.parent
    for child in node.children:
        if child.type in {"export", "modifiers"} and "export" in node_text(child, source):
            return True
    return False


# Node types that introduce a named scope (class / function / method).
_CLASS_SCOPE_TYPES = {
    "class_declaration", "interface_declaration", "enum_declaration",
    "record_declaration", "annotation_type_declaration", "class_definition",
    "type_declaration", "type_spec", "class", "module",
}
_FUNCTION_SCOPE_TYPES = {
    "method_declaration", "constructor_declaration", "function_declaration",
    "generator_function_declaration", "method_definition", "function_definition",
    "arrow_function", "function_expression", "generator_function",
    "method", "singleton_method",
}


def enclosing_scope(node: Any, source: bytes, relpath: str = "") -> str:
    """Return the qualified enclosing scope for a declaration/reference node.

    Walks up the parent chain and builds a dotted qualification:
      * Java method/field/constructor inside a class  -> "ClassName"
      * JS/TS class method/field                      -> "ClassName"
      * Python method inside a class                  -> "ClassName"
      * Python top-level function                     -> module name (from relpath)
      * Nested function                               -> "Outer.Inner"
      * Top-level / unscoped                          -> "" (empty string)

    Best-effort: it does not need to be perfect, only good enough to reduce
    cross-scope false positives.
    """
    parts: list[str] = []
    cur = node.parent
    while cur is not None:
        typ = cur.type
        if typ in _CLASS_SCOPE_TYPES or typ in _FUNCTION_SCOPE_TYPES:
            name_node = cur.child_by_field_name("name")
            nm = identifier_name(name_node, source)
            if nm:
                parts.append(nm)
            elif typ in {"arrow_function", "function_expression", "generator_function"}:
                # Anonymous function: use a stable placeholder so nested
                # symbols still get a distinct scope.
                parts.append(f"<fn:{cur.start_point.row + 1}>")
        # Stop walking once we hit a module/program root.
        if typ in {"program", "module", "compilation_unit", "source_file"}:
            break
        cur = cur.parent

    if not parts:
        # Top-level symbol: for Python use the module name, else unscoped.
        if relpath:
            # Only Python uses module-level scoping for top-level functions.
            return ""
        return ""

    # parts were collected innermost-first; reverse to outermost-first.
    parts.reverse()
    return ".".join(parts)


RECORD_DECL_TYPES = {
    "java": {"class_declaration", "interface_declaration", "enum_declaration",
             "record_declaration", "annotation_type_declaration"},
    "javascript": {"class_declaration"},
    "typescript": {"class_declaration"},
    "tsx": {"class_declaration"},
    "python": {"class_definition"},
    "go": {"type_declaration", "type_spec"},
}

FUNCTION_DECL_TYPES = {
    "java": {"method_declaration", "constructor_declaration"},
    "javascript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "typescript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "tsx": {"function_declaration", "generator_function_declaration", "method_definition"},
    "python": {"function_definition"},
    "go": {"function_declaration", "method_declaration"},
}

VARIABLE_DECLARATOR_TYPES = {
    "javascript": "variable_declarator",
    "typescript": "variable_declarator",
    "tsx": "variable_declarator",
}


def declaration_symbols(root: Any, source: bytes, language: str, relpath: str) -> list[Symbol]:
    symbols: list[Symbol] = []

    # Module name for Python top-level scoping (basename without extension).
    module_name = ""
    if language == "python":
        module_name = Path(relpath).stem

    for node in walk(root):
        typ = node.type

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
                    "class_definition": "class",
                    "type_declaration": "type",
                    "type_spec": "type",
                }.get(typ, "declaration")
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public))

        if language == "java" and typ in FUNCTION_DECL_TYPES["java"]:
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                mods = get_modifiers(node, source)
                public = bool(mods & {"public", "protected"})
                kind = "constructor" if typ == "constructor_declaration" else "method"
                scope = enclosing_scope(node, source, relpath)
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public, scope))

        if language in FUNCTION_DECL_TYPES and typ in FUNCTION_DECL_TYPES[language] and language != "java":
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                public = is_exported(node, source)
                kind = "function" if "function" in typ else "method"
                if language in {"python", "go"}:
                    kind = "function" if typ == "function_definition" else "method"
                scope = enclosing_scope(node, source, relpath)
                if language == "python" and scope == "":
                    scope = module_name
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public, scope))

        if typ == VARIABLE_DECLARATOR_TYPES.get(language):
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                value_node = node.child_by_field_name("value")
                kind = "function" if value_node and value_node.type in {
                    "arrow_function", "function_expression", "generator_function"
                } else "variable"
                public = is_exported(node, source)
                scope = enclosing_scope(node, source, relpath)
                # A variable_declarator that is function-local (not at
                # program/module top level and not exported) is a local.
                if scope and not public and kind == "variable":
                    kind = "local"
                symbols.append(Symbol(language, kind, name, relpath, node.start_point.row + 1, public, scope))

        if language == "java" and typ == "variable_declarator":
            parent = node.parent
            if parent and parent.type == "field_declaration":
                name_node = node.child_by_field_name("name")
                name = identifier_name(name_node, source)
                if name:
                    mods = get_modifiers(parent, source)
                    public = bool(mods & {"public", "protected"})
                    scope = enclosing_scope(node, source, relpath)
                    symbols.append(Symbol(language, "field", name, relpath, node.start_point.row + 1, public, scope))
            elif parent and parent.type == "local_variable_declaration":
                # Java local variable.
                name_node = node.child_by_field_name("name")
                name = identifier_name(name_node, source)
                if name:
                    scope = enclosing_scope(node, source, relpath)
                    symbols.append(Symbol(language, "local", name, relpath, node.start_point.row + 1, False, scope))

        # --- Java parameters ---
        if language == "java" and typ in {"formal_parameter", "spread_parameter"}:
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                scope = enclosing_scope(node, source, relpath)
                symbols.append(Symbol(language, "parameter", name, relpath, node.start_point.row + 1, False, scope))

        # --- JS/TS parameters ---
        if language in {"javascript", "typescript", "tsx"} and typ == "formal_parameters":
            for child in node.children:
                if child.type in {"identifier", "required_parameter", "optional_parameter",
                                  "rest_pattern", "assignment_pattern"}:
                    # resolve the actual name node
                    name_node = child.child_by_field_name("name") or child
                    if name_node.type == "identifier":
                        nm = identifier_name(name_node, source)
                    else:
                        nm = identifier_name(name_node.child_by_field_name("name"), source)
                    if nm:
                        scope = enclosing_scope(node, source, relpath)
                        symbols.append(Symbol(language, "parameter", nm, relpath, node.start_point.row + 1, False, scope))

        # --- Python parameters ---
        if language == "python" and typ in {"parameters", "default_parameter", "typed_parameter"}:
            # `parameters` is the container; its children are the params.
            if typ == "parameters":
                for child in node.children:
                    if child.type in {"identifier", "default_parameter", "typed_parameter",
                                      "typed_default_parameter", "list_splat_pattern",
                                      "dictionary_splat_pattern"}:
                        nm = _python_param_name(child, source)
                        if nm:
                            scope = enclosing_scope(node, source, relpath)
                            symbols.append(Symbol(language, "parameter", nm, relpath, node.start_point.row + 1, False, scope))
            else:
                nm = _python_param_name(node, source)
                if nm:
                    scope = enclosing_scope(node, source, relpath)
                    symbols.append(Symbol(language, "parameter", nm, relpath, node.start_point.row + 1, False, scope))

        if language == "python" and typ in {"assignment", "named_expression"}:
            left = node.child_by_field_name("left")
            if left and left.type in {"identifier", "pattern_list"}:
                name = node_text(left, source).strip().split(",")[0].strip()
                if identifier_name is not None and name:
                    scope = enclosing_scope(node, source, relpath)
                    # Only treat as a local if inside a function/method scope.
                    if scope and scope != module_name:
                        symbols.append(Symbol(language, "local", name, relpath, node.start_point.row + 1, False, scope))
                    else:
                        symbols.append(Symbol(language, "variable", name, relpath, node.start_point.row + 1, False, scope))

        if language == "go" and typ == "var_spec":
            name_node = node.child_by_field_name("name")
            name = identifier_name(name_node, source)
            if name:
                symbols.append(Symbol(language, "variable", name, relpath, node.start_point.row + 1, False))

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

    unique: dict[tuple, Symbol] = {}
    for symbol in symbols:
        unique[symbol.key] = symbol
    return list(unique.values())


def _python_param_name(node: Any, source: bytes) -> str | None:
    """Resolve the identifier name of a Python parameter node."""
    if node is None:
        return None
    if node.type == "identifier":
        return identifier_name(node, source)
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return identifier_name(name_node, source)
    # list_splat_pattern / dictionary_splat_pattern wrap an identifier.
    for child in node.children:
        if child.type == "identifier":
            return identifier_name(child, source)
    return None


def identifier_references(root: Any, source: bytes, language: str) -> Counter[tuple[str, str]]:
    """Collect identifier references keyed by ``(scope, name)``.

    ``scope`` is the enclosing class/function of the reference site (computed
    the same way as for declarations), so a scoped symbol is only "used" when a
    reference occurs in the same scope. An empty scope means the reference is
    at top level / unscoped.

    Returns a ``Counter`` of ``(scope, name)`` pairs. This is a change from the
    original name-only counter, but the function remains importable and its
    callers (``scan_project``) are updated accordingly.
    """
    refs: Counter[tuple[str, str]] = Counter()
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
                name = value.split("::")[-1].split(".")[-1]
                scope = enclosing_scope(node, source)
                refs[(scope, name)] += 1
    return refs


def collect_imports(root: Any, source: bytes, language: str) -> list[tuple[str, int]]:
    imports: list[tuple[str, int]] = []
    for node in walk(root):
        if language == "java" and node.type == "import_declaration":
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
                if txt and not txt.startswith("{"):
                    first = txt.split()[0] if txt.split() else ""
                    first = first.rstrip(",")
                    if first and first not in {"*", "type", "from"}:
                        imports.append((first, line))
                for part in txt.split("{")[1:]:
                    for tok in part.split("}")[0].split(","):
                        tok = tok.strip()
                        if tok and "type " in tok:
                            tok = tok.replace("type ", "", 1).strip()
                        if tok:
                            name = tok.split(" as ")[-1].strip()
                            if name:
                                imports.append((name, line))
        elif language == "python":
            if node.type in {"import_statement", "import_from_statement"}:
                txt = node_text(node, source)
                line = node.start_point.row + 1
                # crude: capture module/name tokens
                for word in re_split_py_import(txt):
                    imports.append((word, line))
    return imports


def re_split_py_import(txt: str) -> list[str]:
    """Extract imported name tokens from a Python import statement."""
    import re
    txt = txt.replace("import", "", 1)
    txt = re.sub(r"as\s+\w+", "", txt)
    names = []
    for part in txt.split(","):
        part = part.strip()
        if not part or part in {"from"}:
            continue
        # `from x import y` -> take y
        if " from " in part:
            continue
        base = part.split(".")[0]
        if base and base.isidentifier():
            names.append(base)
    return names


def detect_unused_imports(root: Any, source: bytes, language: str, relpath: str) -> list[DeadCodeFinding]:
    findings: list[DeadCodeFinding] = []
    imports = collect_imports(root, source, language)
    if not imports:
        return findings

    IMPORT_TYPES = {"import_declaration", "import_statement", "import_clause",
                    "import_specifier", "named_imports", "import_from_statement",
                    "dotted_name"}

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
        cur = node.parent
        inside_import = False
        while cur is not None:
            if cur.type in IMPORT_TYPES:
                inside_import = True
                break
            if cur.type in {"program", "module", "compilation_unit", "class_body", "block"}:
                break
            cur = cur.parent
        if inside_import:
            continue
        used[value.split(".")[-1]] += 1

    for name, line in imports:
        if used[name] == 0:
            snippet = _line_snippet(source, line)
            findings.append(DeadCodeFinding(
                language=language,
                kind="import",
                name=name,
                file=relpath,
                line=line,
                snippet=snippet,
                references=0,
                confidence="Medium",
                reason="Imported name is never referenced in this file.",
            ))
    return findings


def is_likely_entry_point(symbol: Symbol) -> bool:
    name = symbol.name
    if symbol.language == "java":
        # `main`, plus servlet lifecycle methods (container-managed entry points).
        return name == "main" or name in SERVLET_METHODS
    if symbol.language in {"javascript", "typescript", "tsx"}:
        return name in {"main", "default"} or name in REACT_HOOKS
    if symbol.language == "python":
        return name in {"main", "__init__", "__main__"}
    if symbol.language == "ruby":
        return name in {"initialize", "method_missing", "respond_to_missing?"}
    if symbol.language == "go":
        return name == "main"
    return False


def collect_framework_symbols(root: Any, source: bytes, language: str) -> set[str]:
    managed: set[str] = set()

    def annotations_on(node: Any) -> str:
        parts: list[str] = []
        mods_node = node.child_by_field_name("modifiers")
        if mods_node is None:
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
            if typ in {"class_declaration", "interface_declaration", "enum_declaration",
                       "record_declaration", "annotation_type_declaration",
                       "method_declaration", "constructor_declaration", "field_declaration"}:
                txt = annotations_on(node)
                if any(n in txt for n in (SPRING_TYPE_ANNOTATIONS | SPRING_METHOD_ANNOTATIONS
                                          | JAXRS_ANNOTATIONS | TEST_ANNOTATIONS
                                          | SERVLET_ANNOTATIONS)):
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
        for node in walk(root):
            if node.type == "decorator":
                txt = node_text(node, source)
                if any(n in txt for n in ANGULAR_DECORATORS):
                    parent = node.parent
                    if parent is not None:
                        name_node = parent.child_by_field_name("name")
                        if name_node is not None and identifier_name(name_node, source):
                            managed.add(identifier_name(name_node, source))
                        else:
                            for child in parent.children:
                                if child.type in {"class_declaration", "method_definition",
                                                  "public_field_definition"}:
                                    n = child.child_by_field_name("name")
                                    if n is not None and identifier_name(n, source):
                                        managed.add(identifier_name(n, source))
    elif language == "python":
        # Python decorators like @app.route / @router.get / @pytest.fixture
        for node in walk(root):
            if node.type == "decorator":
                txt = node_text(node, source)
                parent = node.parent
                if parent is not None and parent.type == "decorated_definition":
                    def_node = next((c for c in parent.children
                                     if c.type in {"function_definition", "class_definition"}),
                                    parent)
                    name_node = def_node.child_by_field_name("name")
                    nm = identifier_name(name_node, source)
                    if nm:
                        managed.add(nm)

    return managed


# --------------------------------------------------------------------------- #
# Snippet capture
# --------------------------------------------------------------------------- #
def _line_snippet(source: bytes, line: int, width: int = 160, context: int = 0) -> str:
    """Return the text of `line` (1-based), trimmed to `width` chars."""
    try:
        lines = source.decode("utf-8", errors="replace").splitlines()
    except Exception:
        return ""
    out: list[str] = []
    start = max(1, line - context)
    end = min(len(lines), line + context)
    for idx in range(start, end + 1):
        text = lines[idx - 1].strip()
        if len(text) > width:
            text = text[:width] + "…"
        out.append(text)
    return "\n".join(out)


def _node_snippet(source: bytes, node: Any, width: int = 240) -> str:
    text = node_text(node, source)
    text = " ".join(text.split())
    if len(text) > width:
        text = text[:width] + "…"
    return text


# --------------------------------------------------------------------------- #
# Commented-out code detection
# --------------------------------------------------------------------------- #
_COMMENT_SYMBOLS = {
    ".java": ("//", "/*"),
    ".js": ("//", "/*"),
    ".jsx": ("//", "/*"),
    ".mjs": ("//", "/*"),
    ".cjs": ("//", "/*"),
    ".ts": ("//", "/*"),
    ".tsx": ("//", "/*"),
    ".go": ("//", "/*"),
    ".rb": ("#", "=begin"),
    ".py": ("#", "'''"),
    ".c": ("//", "/*"),
    ".h": ("//", "/*"),
    ".cpp": ("//", "/*"),
    ".hpp": ("//", "/*"),
    ".cs": ("//", "/*"),
    ".php": ("//", "/*"),
    ".kt": ("//", "/*"),
    ".swift": ("//", "/*"),
    ".sh": ("#", None),
    ".ps1": ("#", "<#"),
}

# Code keywords/tokens that suggest a commented line is code, not prose.
# Note: structural characters `= ; { } ( ) [ ]` are handled separately in
# `_looks_like_code` and are intentionally NOT listed here.
_CODE_HINTS = [
    "def ", "class ", "import ", "var ", "let ", "const ", "func ",
    "void ", "int ", "string ", "bool ", "float ", "double ", "=>", "->",
    "new ", "if ", "for ", "while ", "elif ", "end", "return ",
    "print(", "console.", "System.out", "public ", "private ", "protected ",
]


def _looks_like_code(line_text: str) -> bool:
    """Heuristic: does a commented line look like code, not prose?

    Requires a *strong* signal (assignment, terminator, braces/closure, a
    call, or a code keyword) rather than a single loose keyword match, so
    prose like "// dead function (never referenced)" is not mis-flagged.
    """
    lower = line_text.lower()
    # Strong structural signals. `=` / `;` / `{}` / `[]` are near-certain code.
    if any(c in line_text for c in "=;{}[]"):
        return True
    # Parentheses are ambiguous (prose has them); only count as code when a
    # code keyword or a method-style call is also present.
    has_paren = "(" in line_text or ")" in line_text
    # Two or more code keywords => code.
    score = sum(1 for hint in _CODE_HINTS if hint.lower() in lower)
    if score >= 2:
        return True
    if has_paren and score >= 1:
        return True
    # A single keyword only counts if it strongly implies a statement.
    strong_single = {"def ", "class ", "return", "import ", "var ", "let ",
                     "const ", "func ", "func(", "void ", "int ", "string ",
                     "new ", "if ", "for ", "while ", "print(", "console.",
                     "=>", "->"}
    return any(kw in lower for kw in strong_single) or (
        ":" in line_text and any(kw in lower for kw in {"def ", "class ", "if ", "for ", "while "})
    )


def _strip_comment(text: str, symbols: tuple[str, str | None]) -> str:
    line_comment, block_start = symbols
    # strip line comment
    if line_comment in text:
        idx = text.index(line_comment)
        text = text[:idx]
    return text.strip()


def _detect_commented_code_in_file(path: Path, root_dir: Path,
                                   relpath: str) -> list[CommentedCodeFinding]:
    """Find commented-out code in a single file. Returns findings for it."""
    findings: list[CommentedCodeFinding] = []
    suffix = path.suffix.lower()
    if suffix not in _COMMENT_SYMBOLS:
        return findings
    try:
        source = path.read_bytes()
        lines = source.decode("utf-8", errors="replace").splitlines()
    except Exception:
        return findings

    symbols = _COMMENT_SYMBOLS[suffix]
    in_block = False
    block_start = 0
    block_lines: list[str] = []
    block_code_score = 0

    def flush_block(end_line: int) -> None:
        nonlocal block_lines, block_code_score
        if len(block_lines) >= 1 and block_code_score >= 1:
            snippet = "\n".join(block_lines[:20])
            findings.append(CommentedCodeFinding(
                file=relpath,
                line=block_start,
                end_line=end_line,
                snippet=snippet,
                reason="Commented-out code block detected (multi-line).",
            ))
        block_lines = []
        block_code_score = 0

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        line_comment, block_start_sym = symbols

        # Single-line comment containing code
        if stripped.startswith(line_comment):
            body = stripped[len(line_comment):].strip()
            if body and _looks_like_code(body):
                # skip pure TODO/FIXME markers with no code
                if body.upper().startswith(("TODO", "FIXME", "NOTE", "HACK")) and len(body) < 40:
                    continue
                findings.append(CommentedCodeFinding(
                    file=relpath,
                    line=idx,
                    end_line=idx,
                    snippet=body[:240],
                    reason="Commented-out single-line code.",
                ))
            continue

        # Block comment handling (/* ... */, ''' ... ''', =begin ... =end)
        if block_start_sym and block_start_sym in stripped:
            if not in_block:
                in_block = True
                block_start = idx
                block_lines = []
                block_code_score = 0
            # content after opener on same line
            after = stripped.split(block_start_sym, 1)[1]
            block_lines.append(after)
            if _looks_like_code(after):
                block_code_score += 1
            continue

        if in_block:
            ends = {"/*": "*/", "'''": "'''", '"""': '"""', "<#": "#>",
                    "=begin": "=end"}
            end_sym = ends.get(block_start_sym)
            if end_sym and end_sym in stripped:
                before = stripped.split(end_sym, 1)[0]
                if before:
                    block_lines.append(before)
                    if _looks_like_code(before):
                        block_code_score += 1
                flush_block(idx)
                in_block = False
            else:
                block_lines.append(stripped)
                if _looks_like_code(stripped):
                    block_code_score += 1
            continue

    if in_block:
        flush_block(len(lines))

    return findings


def detect_commented_code_files(files: list[Path], root_dir: Path,
                                include_tests: bool,
                                progress=None,
                                cancel_check=None) -> list[CommentedCodeFinding]:
    """Detect commented code across a pre-collected `files` list (with progress).

    `cancel_check` is an optional zero-arg callable that raises `ScanCancelled`
    when the user aborts, so long phases can stop promptly.
    """
    findings: list[CommentedCodeFinding] = []
    total = len(files)
    for idx, path in enumerate(files, start=1):
        if cancel_check is not None:
            cancel_check()
        relpath = str(path.relative_to(root_dir))
        if progress is not None:
            progress(f"Checking comments: {relpath}", idx, total)
        findings.extend(_detect_commented_code_in_file(path, root_dir, relpath))
    findings.sort(key=lambda f: (f.file, f.line))
    return findings


def detect_commented_code(root_dir: Path, include_tests: bool) -> list[CommentedCodeFinding]:
    """Find commented-out code blocks by scanning source files textually."""
    files = _collect_source_files(root_dir, include_tests)
    return detect_commented_code_files(files, root_dir, include_tests)


# --------------------------------------------------------------------------- #
# Top-level scan
# --------------------------------------------------------------------------- #
def _collect_source_files(root_dir: Path, include_tests: bool) -> list[Path]:
    """Return the list of source files to scan (language/comment/PII files),
    in a stable order, excluding dependency/test/build directories."""
    files: list[Path] = []
    for path in root_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILENAMES:
            continue
        if not include_tests and any(part.lower() in TEST_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        files.append(path)
    files.sort()
    return files


# Thread-local parser cache. tree-sitter `Parser` instances are NOT safe to
# share across threads, so each worker thread gets its own parser per language.
_parser_tls = threading.local()


def _get_parser_threadsafe(language: str) -> Any:
    cache = getattr(_parser_tls, "cache", None)
    if cache is None:
        cache = {}
        _parser_tls.cache = cache
    if language not in cache:
        lang = _get_language(language)
        cache[language] = _TreeSitterParser(lang)
    return cache[language]


def _analyze_file(path: Path, root_dir: Path, language: str):
    """Analyze a single source file's AST. Called from worker threads.

    Returns a tuple:
        (syms, snippet_map, refs_counter, framework_set, import_findings)
    or None if the file could not be parsed.
    """
    relpath = str(path.relative_to(root_dir))
    try:
        source = path.read_bytes()
        parser = _get_parser_threadsafe(language)
        tree = parser.parse(source)
    except Exception as exc:
        print(f"Warning: could not parse {path}: {exc}", file=sys.stderr)
        return None

    syms = declaration_symbols(tree.root_node, source, language, relpath)
    snippet_map = {s.key: _line_snippet(source, s.line) for s in syms}
    refs = identifier_references(tree.root_node, source, language)
    framework = collect_framework_symbols(tree.root_node, source, language)
    imports = detect_unused_imports(tree.root_node, source, language, relpath)
    return (syms, snippet_map, refs, framework, imports)


def scan_project(root_dir: Path, include_tests: bool = False,
                 include_pii: bool = True, mask_pii: bool = True,
                 scan_dead_code: bool = True, scan_commented: bool = True,
                 scan_pii: bool | None = None, progress=None,
                 cancel_event: threading.Event | None = None,
                 max_workers: int = 0,
                 use_multiprocessing: bool = False) -> ScanResult:
    """Scan a project for dead code, commented code and/or PII.

    The three categories can be toggled independently:
      * `scan_dead_code`  - analyze unused declarations & imports (AST).
      * `scan_commented`  - detect commented-out ("zombie") code.
      * `scan_pii`        - detect PII & secrets.
    `include_pii` is retained as a backward-compatible alias for `scan_pii`
    (when `scan_pii` is None).

    `progress` is an optional callable `progress(message: str, done: int,
    total: int)` invoked as scanning advances, used for live logs + ETA.

    `cancel_event` (optional threading.Event) - when set, the scan aborts as
    soon as possible and raises `ScanCancelled`.

    `max_workers` - worker count for parallel file parsing (0 = auto = CPU count).

    `use_multiprocessing` - if True, parse files in separate processes via
    ProcessPoolExecutor (true multi-core, bypasses the GIL). This is the
    recommended mode for large projects on a normal machine, but note it does
    not work inside restricted sandboxes that block process pipes.
    """
    if scan_pii is None:
        scan_pii = include_pii

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Scan cancelled by user.")

    def _emit(message: str, done: int = 0, total: int = 0) -> None:
        if progress is not None:
            progress(message, done, total)

    files = _collect_source_files(root_dir, include_tests)
    total_files = len(files)
    _emit(f"Discovered {total_files} source file(s).", 0, total_files)

    # Count how many phases will run, for accurate progress reporting.
    active_phases = sum([scan_dead_code, scan_commented, scan_pii])
    phase_index = 0

    all_symbols: list[Symbol] = []
    global_refs: Counter[tuple[str, str]] = Counter()
    framework_symbols: set[str] = set()
    import_findings: list[DeadCodeFinding] = []
    files_scanned = 0
    snippet_by_symbol: dict[tuple, str] = {}

    # ------------------------------------------------------------------ #
    # Phase 1: dead code (declarations, references, imports) — parallel
    # ------------------------------------------------------------------ #
    if scan_dead_code:
        phase_index += 1
        _emit(f"Phase {phase_index}/{active_phases}: analyzing declarations & references…",
              0, total_files)

        # Only files with a known language need AST analysis in this phase.
        ast_files = [
            (path, LANGUAGES[path.suffix.lower()])
            for path in files
            if path.suffix.lower() in LANGUAGES
        ]

        if max_workers <= 0:
            max_workers = min(32, (os.cpu_count() or 4))

        if max_workers > 1 and len(ast_files) > 1:
            Executor = ProcessPoolExecutor if use_multiprocessing else ThreadPoolExecutor
            # ProcessPool needs args as separate parallel iterables via map;
            # ThreadPool accepts submit(kwargs). Use a small helper to keep the
            # merge path identical for both.
            try:
                with Executor(max_workers=max_workers) as pool:
                    if use_multiprocessing:
                        # map over zipped iterables of the three args
                        futures = pool.map(
                            _analyze_file,
                            [p for p, _ in ast_files],
                            [root_dir] * len(ast_files),
                            [l for _, l in ast_files],
                            chunksize=max(1, len(ast_files) // (max_workers * 4)),
                        )
                        done_count = 0
                        for result in futures:
                            _check_cancel()
                            done_count += 1
                            path = ast_files[done_count - 1][0]
                            relpath = str(path.relative_to(root_dir))
                            _emit(f"Scanning {relpath}", done_count, len(ast_files))
                            if result is None:
                                continue
                            syms, snippet_map, refs, framework, imports = result
                            files_scanned += 1
                            all_symbols.extend(syms)
                            snippet_by_symbol.update(snippet_map)
                            global_refs.update(refs)
                            framework_symbols.update(framework)
                            import_findings.extend(imports)
                    else:
                        future_map = {
                            pool.submit(_analyze_file, path, root_dir, lang): path
                            for path, lang in ast_files
                        }
                        done_count = 0
                        for future in as_completed(future_map):
                            _check_cancel()
                            path = future_map[future]
                            done_count += 1
                            relpath = str(path.relative_to(root_dir))
                            _emit(f"Scanning {relpath}", done_count, len(ast_files))
                            try:
                                result = future.result()
                            except Exception as exc:
                                print(f"Warning: could not parse {path}: {exc}", file=sys.stderr)
                                continue
                            if result is None:
                                continue
                            syms, snippet_map, refs, framework, imports = result
                            files_scanned += 1
                            all_symbols.extend(syms)
                            snippet_by_symbol.update(snippet_map)
                            global_refs.update(refs)
                            framework_symbols.update(framework)
                            import_findings.extend(imports)
            except (PermissionError, OSError) as exc:
                # Fall back to sequential if process pipes are blocked (sandbox).
                _emit("Multiprocessing unavailable; falling back to sequential scan.",
                      done_count if 'done_count' in dir() else 0, len(ast_files))
                for idx, (path, language) in enumerate(ast_files, start=1):
                    _check_cancel()
                    relpath = str(path.relative_to(root_dir))
                    _emit(f"Scanning {relpath}", idx, len(ast_files))
                    result = _analyze_file(path, root_dir, language)
                    if result is None:
                        continue
                    syms, snippet_map, refs, framework, imports = result
                    files_scanned += 1
                    all_symbols.extend(syms)
                    snippet_by_symbol.update(snippet_map)
                    global_refs.update(refs)
                    framework_symbols.update(framework)
                    import_findings.extend(imports)
        else:
            # Sequential fallback (small file set or single worker).
            for idx, (path, language) in enumerate(ast_files, start=1):
                _check_cancel()
                relpath = str(path.relative_to(root_dir))
                _emit(f"Scanning {relpath}", idx, len(ast_files))
                result = _analyze_file(path, root_dir, language)
                if result is None:
                    continue
                syms, snippet_map, refs, framework, imports = result
                files_scanned += 1
                all_symbols.extend(syms)
                snippet_by_symbol.update(snippet_map)
                global_refs.update(refs)
                framework_symbols.update(framework)
                import_findings.extend(imports)

    definitions_by_name: Counter[str] = Counter(s.name for s in all_symbols)
    # Count of definitions per (scope, name) for scoped symbols.
    definitions_by_scope_name: Counter[tuple[str, str]] = Counter(
        (s.scope, s.name) for s in all_symbols if s.scope
    )
    # Total occurrences of each name across ALL scopes (ignoring scope).
    occurrences_by_name: Counter[str] = Counter()
    for (_scope, name), count in global_refs.items():
        occurrences_by_name[name] += count

    findings: list[DeadCodeFinding] = []

    # Symbol kinds that are commonly invoked/referenced through an object
    # receiver (`obj.method()`, `this.field`, `obj.field`) whose declaring type
    # cannot be resolved statically, OR whose references naturally live in a
    # different (method) scope than their declaration. For these we fall back to
    # a name-wide match so we don't false-positive on cross-scope access.
    RECEIVER_KINDS = {"method", "function", "constructor", "field"}

    for symbol in all_symbols:
        if symbol.name in framework_symbols:
            continue

        # Scope-aware reference resolution:
        #   * methods/functions/constructors -> used if the name is referenced
        #     in ANY scope (receiver type is unknown at the call site).
        #   * other scoped symbols (field/local/parameter/variable/class) ->
        #     used only if a reference matches the exact (scope, name).
        #   * unscoped symbols -> used if any reference to `name` exists.
        if symbol.kind in RECEIVER_KINDS:
            occurrences = occurrences_by_name[symbol.name]
            refs = max(0, occurrences - definitions_by_name[symbol.name])
        elif symbol.scope:
            occurrences = global_refs[(symbol.scope, symbol.name)]
            defs_in_scope = definitions_by_scope_name[(symbol.scope, symbol.name)]
            refs = max(0, occurrences - defs_in_scope)
        else:
            occurrences = occurrences_by_name[symbol.name]
            refs = max(0, occurrences - definitions_by_name[symbol.name])

        if refs > 0 or is_likely_entry_point(symbol):
            continue

        if symbol.exported_or_public:
            confidence = "Low"
        elif symbol.kind in {"function", "method", "class", "module", "interface",
                             "enum", "record", "type"}:
            confidence = "Medium"
        elif symbol.kind in {"parameter", "local"}:
            confidence = "Low"
        else:
            confidence = "Low"

        if symbol.kind in {"parameter", "local"}:
            reason = "Local variable/parameter appears unused (heuristic)."
        else:
            reason = "No matching identifier references found across parsed source files."
            if symbol.exported_or_public:
                reason += " Public/exported API: may be consumed externally (library/API surface)."
            if symbol.kind in {"class", "module", "interface", "enum", "record", "type"}:
                reason += " External use, reflection or framework discovery may be invisible."
            elif symbol.kind in {"method", "function"}:
                reason += " Dynamic calls, callbacks or framework hooks may be invisible."
            else:
                reason += " Check generated code and language-specific runtime behavior."

        findings.append(DeadCodeFinding(
            language=symbol.language,
            kind=symbol.kind,
            name=symbol.name,
            file=symbol.file,
            line=symbol.line,
            snippet=snippet_by_symbol.get(symbol.key, ""),
            references=refs,
            confidence=confidence,
            reason=reason,
        ))

    findings.sort(key=lambda f: (f.language, f.file, f.line, f.name))
    findings.extend(import_findings)
    findings.sort(key=lambda f: (f.language, f.file, f.line, f.name))

    # Optional: clear findings if dead-code scan was disabled.
    if not scan_dead_code:
        findings = []
        import_findings = []

    # ------------------------------------------------------------------ #
    # Phase 2: commented-out code
    # ------------------------------------------------------------------ #
    commented: list[CommentedCodeFinding] = []
    if scan_commented:
        _check_cancel()
        phase_index += 1
        _emit(f"Phase {phase_index}/{active_phases}: detecting commented-out code…",
              total_files, total_files)
        commented = detect_commented_code_files(files, root_dir, include_tests,
                                                 _emit, _check_cancel)

    # ------------------------------------------------------------------ #
    # Phase 3: PII & secrets
    # ------------------------------------------------------------------ #
    pii: list[PiiFinding] = []
    if scan_pii:
        _check_cancel()
        phase_index += 1
        _emit(f"Phase {phase_index}/{active_phases}: scanning for PII & secrets…",
              total_files, total_files)
        from pii_detector import scan_directory
        pii = scan_directory(root_dir, include_tests, mask=mask_pii,
                             progress=_emit, cancel_check=_check_cancel)

    _emit("Scan complete.", total_files, total_files)
    return ScanResult(
        dead_code=findings,
        commented_code=commented,
        pii=pii,
        files_scanned=files_scanned,
        total_declarations=len(all_symbols),
    )