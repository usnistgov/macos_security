#!/usr/bin/env python3
"""Generate Starlight API reference pages from the main branch.

Reads each Python module under ``src/mscp/`` from the ``main`` branch via
``git show``, parses it with ``ast``, and emits one Markdown page per module
into ``src/content/docs/api/``. Run from the repository root::

    python3 scripts/gen_api_docs.py

The script has no third-party dependencies; standard library only.
"""

from __future__ import annotations

import ast
import copy
import posixpath
import re
import shutil
import subprocess
import sys
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE_BRANCH = "main"
# Restrict generation to a single Python (sub)package within the source tree.
SOURCE_PREFIX = "src/mscp/"
# Dotted-name prefix corresponding to SOURCE_PREFIX (e.g. "mscp.classes.").
MODULE_PREFIX = (
    SOURCE_PREFIX.removeprefix("src/").rstrip("/").replace("/", ".") + "."
)
OUTPUT_DIR = REPO_ROOT / "src" / "content" / "docs" / "api"

# Paths (relative to repo root) to exclude from documentation entirely.
# These are internal implementation packages, not public library API.
SKIP_PATHS = {
    "src/mscp/generate",
    "src/mscp/admin_utils",
    "src/mscp/cli.py",
}


def run_git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def list_python_files() -> list[str]:
    out = run_git("ls-tree", "-r", SOURCE_BRANCH, "--name-only")
    files: list[str] = []
    for line in out.splitlines():
        rel = line.strip()
        if not (rel.startswith(SOURCE_PREFIX) and rel.endswith(".py")):
            continue
        SOURCE_FILES.add(rel)
        # Astro excludes underscore-prefixed slugs from routing, so skip
        # entry-point shims like __main__.py that have no API surface anyway.
        if Path(rel).name == "__main__.py":
            continue
        if any(rel == p or rel.startswith(p + "/") for p in SKIP_PATHS):
            continue
        files.append(rel)
    return sorted(files)


def read_file(path: str) -> str:
    return run_git("show", f"{SOURCE_BRANCH}:{path}")


@dataclass
class FunctionDoc:
    name: str
    signature: str
    docstring: str | None
    decorators: list[str] = field(default_factory=list)
    is_async: bool = False


@dataclass
class ClassDoc:
    name: str
    bases: list[str]
    docstring: str | None
    methods: list[FunctionDoc] = field(default_factory=list)


@dataclass
class ConstantDoc:
    name: str
    declaration: str  # e.g. 'APPLE_OS = ["macos", "ios"]'
    comment: str | None  # text of the "#:" lines above it


@dataclass
class ModuleDoc:
    rel_path: str  # e.g. "macsecurityrule.py" (relative to SOURCE_PREFIX)
    module_dotted: str  # e.g. "mscp.classes.macsecurityrule"
    module_docstring: str | None
    functions: list[FunctionDoc]
    classes: list[ClassDoc]
    exports: list[str]  # __all__, if defined
    constants: list[ConstantDoc] = field(default_factory=list)
    # name -> (module it is imported from, name it has there)
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    names: set[str] = field(default_factory=set)  # everything defined at top level
    anchors: dict[str, str] = field(default_factory=dict)  # symbol -> heading id

    @property
    def is_init(self) -> bool:
        return Path(self.rel_path).name == "__init__.py"

    @property
    def name_is_private(self) -> bool:
        """Astro leaves underscore-prefixed files out of the site."""
        return Path(self.rel_path).name.startswith("_") and not self.is_init

    @property
    def url_dir(self) -> str:
        """Page location relative to the API root, e.g. "classes/baseline"."""
        rel = Path(self.rel_path)
        parent = "" if rel.parent == Path(".") else rel.parent.as_posix()
        if self.is_init:
            return parent
        return posixpath.join(parent, rel.stem)


# Every parsed module by dotted name. Filled in main() so that overview pages
# can link to the pages around them.
MODULES: dict[str, ModuleDoc] = {}
# Every .py path under SOURCE_PREFIX on the branch, including the skipped ones.
SOURCE_FILES: set[str] = set()


def is_public(name: str) -> bool:
    if name == "__init__":
        return True
    return not name.startswith("_")


# Signatures longer than this are wrapped one parameter per line.
MAX_SIGNATURE_WIDTH = 80


def split_params(args: ast.arguments) -> list[str]:
    """Return each parameter as its own string, in source order."""

    def fmt(arg: ast.arg, default: ast.expr | None = None, prefix: str = "") -> str:
        text = prefix + arg.arg
        if arg.annotation is not None:
            text += f": {ast.unparse(arg.annotation)}"
        if default is not None:
            text += f"={ast.unparse(default)}"
        return text

    params: list[str] = []
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    for index, (arg, default) in enumerate(zip(positional, defaults)):
        params.append(fmt(arg, default))
        if args.posonlyargs and index == len(args.posonlyargs) - 1:
            params.append("/")
    if args.vararg is not None:
        params.append(fmt(args.vararg, prefix="*"))
    elif args.kwonlyargs:
        params.append("*")
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        params.append(fmt(arg, default))
    if args.kwarg is not None:
        params.append(fmt(args.kwarg, prefix="**"))
    return params


def without_first_param(args: ast.arguments) -> ast.arguments:
    """Copy of `args` minus the leading self/cls parameter."""
    trimmed = copy.copy(args)
    if trimmed.posonlyargs:
        trimmed.posonlyargs = trimmed.posonlyargs[1:]
    elif trimmed.args:
        trimmed.args = trimmed.args[1:]
    else:
        return args
    remaining = len(trimmed.posonlyargs) + len(trimmed.args)
    trimmed.defaults = trimmed.defaults[-remaining:] if remaining else []
    return trimmed


def format_signature(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    in_class: bool = False,
) -> str:
    decorators = extract_decorators(func)
    returns = f" -> {ast.unparse(func.returns)}" if func.returns is not None else ""
    # A property is read like an attribute, so show it without a call.
    if in_class and "property" in decorators:
        return f"{func.name}{returns}"
    func_args = func.args
    # self/cls is never passed by the caller.
    if in_class and "staticmethod" not in decorators:
        func_args = without_first_param(func_args)
    args = ast.unparse(func_args)
    one_line = f"{func.name}({args}){returns}"
    params = split_params(func_args)
    # Only wrap when the split is a faithful copy of what ast produced.
    if (
        len(one_line) <= MAX_SIGNATURE_WIDTH
        or len(params) < 2
        or ", ".join(params) != args
    ):
        return one_line
    body = "".join(f"    {param},\n" for param in params)
    return f"{func.name}(\n{body}){returns}"


def extract_decorators(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    return [ast.unparse(d) for d in func.decorator_list]


def parse_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    in_class: bool = False,
) -> FunctionDoc | None:
    if not is_public(node.name):
        return None
    return FunctionDoc(
        name=node.name,
        signature=format_signature(node, in_class),
        docstring=ast.get_docstring(node),
        decorators=extract_decorators(node),
        is_async=isinstance(node, ast.AsyncFunctionDef),
    )


def parse_class(node: ast.ClassDef) -> ClassDoc | None:
    if not is_public(node.name):
        return None
    methods: list[FunctionDoc] = []
    for item in node.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            method = parse_function(item, in_class=True)
            if method is not None:
                methods.append(method)
    return ClassDoc(
        name=node.name,
        bases=[ast.unparse(b) for b in node.bases],
        docstring=ast.get_docstring(node),
        methods=methods,
    )


def extract_dunder_all(tree: ast.Module) -> list[str]:
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "__all__":
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    return [
                        elt.value
                        for elt in node.value.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
    return []


def doc_comment(lines: list[str], lineno: int) -> str | None:
    """Text of the "#:" comment lines directly above a 1-based line number."""
    found: list[str] = []
    index = lineno - 2
    while index >= 0 and lines[index].strip().startswith("#:"):
        found.append(lines[index].strip()[2:].strip())
        index -= 1
    return " ".join(reversed(found)) or None


def format_value(value: ast.expr, prefix: str) -> str:
    """Unparse a value, one element per line if it would run too wide."""
    text = ast.unparse(value)
    if len(prefix) + len(text) <= MAX_SIGNATURE_WIDTH:
        return text
    if isinstance(value, ast.Dict) and all(key is not None for key in value.keys):
        entries = [
            f"{ast.unparse(key)}: {ast.unparse(val)}"
            for key, val in zip(value.keys, value.values)
        ]
        brackets = "{}"
    elif isinstance(value, (ast.List, ast.Tuple, ast.Set)) and value.elts:
        entries = [ast.unparse(elt) for elt in value.elts]
        brackets = {ast.List: "[]", ast.Tuple: "()", ast.Set: "{}"}[type(value)]
    else:
        return text
    body = "".join(f"    {entry},\n" for entry in entries)
    return f"{brackets[0]}\n{body}{brackets[1]}"


def parse_constant(
    node: ast.Assign | ast.AnnAssign, lines: list[str]
) -> ConstantDoc | None:
    """Module-level constant: an UPPER_CASE name, or any name with a "#:" comment."""
    if isinstance(node, ast.Assign):
        if len(node.targets) != 1:
            return None
        target, annotation = node.targets[0], None
    else:
        target, annotation = node.target, node.annotation
    if not isinstance(target, ast.Name) or node.value is None:
        return None
    name = target.id
    comment = doc_comment(lines, node.lineno)
    if not is_public(name) or not (name.isupper() or comment):
        return None
    prefix = name + (f": {ast.unparse(annotation)}" if annotation is not None else "") + " = "
    return ConstantDoc(
        name=name,
        declaration=prefix + format_value(node.value, prefix),
        comment=comment,
    )


def collect_imports(tree: ast.Module, package: str) -> dict[str, tuple[str, str]]:
    """Map each name imported from inside mscp to where it comes from."""
    found: dict[str, tuple[str, str]] = {}
    top = MODULE_PREFIX.rstrip(".")
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        if node.level:
            base = package.split(".")
            base = base[: len(base) - (node.level - 1)]
            origin = ".".join(base + ([node.module] if node.module else []))
        elif node.module and (node.module == top or node.module.startswith(top + ".")):
            origin = node.module
        else:
            continue
        for alias in node.names:
            found[alias.asname or alias.name] = (origin, alias.name)
    return found


def collect_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    # Module-level try/if/with blocks still define module-level names.
    pending = list(tree.body)
    while pending:
        node = pending.pop(0)
        if isinstance(node, (ast.Try, ast.If, ast.With)):
            for part in ("body", "orelse", "finalbody"):
                pending.extend(getattr(node, part, []))
            for handler in getattr(node, "handlers", []):
                pending.extend(handler.body)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def parse_module(rel_path: str, source: str) -> ModuleDoc:
    tree = ast.parse(source)
    source_lines = source.split("\n")
    exports = extract_dunder_all(tree)
    exports_set = set(exports)  # non-empty only when __all__ is defined

    functions: list[FunctionDoc] = []
    classes: list[ClassDoc] = []
    constants: list[ConstantDoc] = []
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            constant = parse_constant(node, source_lines)
            if constant is not None and not (
                exports_set and constant.name not in exports_set
            ):
                constants.append(constant)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if exports_set and node.name not in exports_set:
                continue
            func = parse_function(node)
            if func is not None:
                functions.append(func)
        elif isinstance(node, ast.ClassDef):
            if exports_set and node.name not in exports_set:
                continue
            cls = parse_class(node)
            if cls is not None:
                classes.append(cls)

    package_rel = rel_path[len(SOURCE_PREFIX):]  # e.g. "macsecurityrule.py"
    dotted = MODULE_PREFIX + package_rel.removesuffix(".py").replace("/", ".")
    if dotted.endswith(".__init__"):
        dotted = dotted.removesuffix(".__init__")
    dotted = dotted.rstrip(".")

    return ModuleDoc(
        rel_path=package_rel,
        module_dotted=dotted,
        module_docstring=ast.get_docstring(tree),
        functions=functions,
        classes=classes,
        exports=exports,
        constants=constants,
        imports=collect_imports(
            tree, dotted if rel_path.endswith("__init__.py") else dotted.rpartition(".")[0]
        ),
        names=collect_names(tree),
    )


# ---- Markdown rendering ---------------------------------------------------


def md_escape_frontmatter(text: str) -> str:
    return text.replace('"', '\\"').replace("\n", " ").strip()


def first_sentence(text: str | None) -> str:
    if not text:
        return ""
    cleaned = text.strip().split("\n\n", 1)[0]
    cleaned = " ".join(cleaned.split())
    for sep in (". ", "! ", "? "):
        if sep in cleaned:
            return cleaned.split(sep, 1)[0] + sep.strip()
    return cleaned


# Google-style docstring section headers we know how to render.
# Listed in lowercase for case-insensitive matching; canonical capitalisation
# is preserved when emitting the section header.
_LIST_SECTIONS = {
    "args", "arguments", "parameters", "params",
    "attributes", "attribute",
    "returns", "return",
    "yields", "yield",
    "raises", "raise", "exceptions", "except",
    "class methods", "methods",
    "side effects",
}
_BLOCK_SECTIONS = {
    "example", "examples",
    "note", "notes",
    "warning", "warnings",
    "see also", "references",
    "todo",
}
_KNOWN_SECTIONS = _LIST_SECTIONS | _BLOCK_SECTIONS

_SECTION_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z ]*):\s*$")
_ITEM_RE = re.compile(
    r"^(?P<name>\S+?)\s*(?:\((?P<type>[^)]+)\))?\s*:\s*(?P<desc>.*)$"
)


def _split_into_items(body: str) -> list[str]:
    """Group lines under a Google-style section into individual items.

    Items are flush-left; continuation text is indented further. A flush-left
    line that doesn't look like a new item ("name: ..." or a "- " bullet) is
    wrapped prose and stays with the item before it. Returns a list of
    single-line item strings (continuation lines collapsed with spaces),
    preserving order.
    """
    items: list[list[str]] = []
    current: list[str] = []
    for line in body.split("\n"):
        if not line.strip():
            if current:
                current.append("")
            continue
        starts_item = line[:2] in ("- ", "* ") or _ITEM_RE.match(line)
        if line[0] not in (" ", "\t") and (starts_item or not current):
            if current:
                items.append(current)
            current = [line.rstrip()]
        else:
            current.append(line.strip())

    if current:
        items.append(current)

    flattened: list[str] = []
    for item in items:
        joined = " ".join(part for part in item if part)
        if joined:
            flattened.append(joined)
    return flattened


def _render_list_section(header: str, body: str) -> str:
    items = _split_into_items(body)
    if not items:
        return f"**{header}**"

    bullets: list[str] = []
    for item in items:
        # Some docstrings already prefix items with "- " or "* " — drop it
        # so we don't end up with "- - foo".
        if item[:2] in ("- ", "* "):
            item = item[2:]
        m = _ITEM_RE.match(item)
        if m:
            name = m.group("name")
            type_ = m.group("type")
            desc = m.group("desc")
            type_part = f" *({type_})*" if type_ else ""
            desc_part = f" — {desc}" if desc else ""
            bullets.append(f"- **`{name}`**{type_part}{desc_part}")
        else:
            bullets.append(f"- {item}")
    return f"**{header}**\n\n" + "\n".join(bullets)


def _render_block_section(header: str, body: str) -> str:
    body = body.rstrip()
    if not body:
        return f"**{header}**"
    lower = header.lower()
    if lower in ("example", "examples"):
        return f"**{header}**\n\n```python\n{body}\n```"
    quoted = "\n".join(f"> {line}" if line else ">" for line in body.split("\n"))
    return f"**{header}**\n\n{quoted}"


_RST_LITERAL_RE = re.compile(r"(?<!`)``(?!`)([^`]+?)``(?!`)")


def rst_literals(block: str) -> str:
    """Turn reStructuredText ``literal`` spans into Markdown `literal` spans."""
    if "```" in block:  # fenced code, leave it alone
        return block
    block = _RST_LITERAL_RE.sub(r"`\1`", block)
    # A bare "" would be typeset as curly quotes; keep it a literal empty string.
    return re.sub(r'(?<![`\w"])""(?![`\w"])', '`""`', block)


def render_docstring(text: str | None) -> str:
    """Render a docstring as Markdown.

    Recognises Google-style sections (``Args:``, ``Returns:``, ``Attributes:``
    etc.) and emits them as bullet lists or block callouts so they don't
    collapse into a single paragraph. Free-form prose passes through.
    """
    if not text:
        return ""

    cleaned = textwrap.dedent(text).strip("\n")
    lines = cleaned.split("\n")

    blocks: list[str] = []
    paragraph: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            blocks.append("\n".join(paragraph).strip())
            paragraph.clear()

    i = 0
    while i < len(lines):
        line = lines[i]
        m = _SECTION_HEADER_RE.match(line)
        if m and m.group(1).strip().lower() in _KNOWN_SECTIONS:
            flush_paragraph()
            header = m.group(1).strip()
            i += 1
            body_lines: list[str] = []
            while i < len(lines):
                bl = lines[i]
                if bl.strip() == "":
                    # Blank line ends the section unless the next non-blank
                    # line is still indented (i.e. a continuation).
                    j = i + 1
                    while j < len(lines) and lines[j].strip() == "":
                        j += 1
                    if j < len(lines) and lines[j][:1] in (" ", "\t"):
                        body_lines.append("")
                        i += 1
                        continue
                    break
                if bl[:1] not in (" ", "\t"):
                    break
                body_lines.append(bl)
                i += 1

            body = textwrap.dedent("\n".join(body_lines)).strip("\n")
            if header.lower() in _LIST_SECTIONS:
                blocks.append(_render_list_section(header, body))
            else:
                blocks.append(_render_block_section(header, body))
        elif line.strip() == "":
            flush_paragraph()
            i += 1
        else:
            paragraph.append(line)
            i += 1

    flush_paragraph()
    return "\n\n".join(rst_literals(b) for b in blocks if b) + "\n"


def render_function(func: FunctionDoc, heading_level: int) -> str:
    h = "#" * heading_level
    prefix = "async " if func.is_async else ""
    parts: list[str] = [
        f"{h} {func.name}",
        "",
        "```python",
        f"{prefix}{func.signature}",
        "```",
        "",
    ]
    _IMPLICIT_DECORATORS = {"classmethod", "staticmethod", "property"}
    extra_decos = [
        d for d in func.decorators
        if d not in _IMPLICIT_DECORATORS and not d.endswith((".setter", ".deleter"))
    ]
    if extra_decos:
        decos = ", ".join(f"`@{d}`" for d in extra_decos)
        parts.append(f"*Decorators:* {decos}")
        parts.append("")
    if func.docstring:
        parts.append(render_docstring(func.docstring))
    return "\n".join(parts).rstrip() + "\n"


def _method_category(method: FunctionDoc) -> str:
    for d in method.decorators:
        if d == "classmethod":
            return "class_methods"
        if d == "staticmethod":
            return "static_methods"
        if d == "property" or d.endswith(".setter") or d.endswith(".deleter"):
            return "properties"
    if method.name == "__init__":
        return "constructor"
    return "methods"


_METHOD_SECTION_ORDER = [
    ("constructor", "Constructor"),
    ("class_methods", "Class Methods"),
    ("static_methods", "Static Methods"),
    ("properties", "Properties"),
    ("methods", "Methods"),
]


def render_class(cls: ClassDoc, heading_level: int) -> str:
    h = "#" * heading_level
    bases = f"({', '.join(cls.bases)})" if cls.bases else ""
    parts: list[str] = [
        f"{h} {cls.name}",
        "",
        "```python",
        f"class {cls.name}{bases}",
        "```",
        "",
    ]
    if cls.docstring:
        parts.append(render_docstring(cls.docstring))

    if cls.methods:
        buckets: dict[str, list[FunctionDoc]] = {key: [] for key, _ in _METHOD_SECTION_ORDER}
        for method in cls.methods:
            buckets[_method_category(method)].append(method)

        for key, label in _METHOD_SECTION_ORDER:
            if not buckets[key]:
                continue
            parts.append("")
            parts.append(f"{'#' * (heading_level + 1)} {label}")
            parts.append("")
            for method in buckets[key]:
                parts.append(render_function(method, heading_level + 2))

    return "\n".join(parts).rstrip() + "\n"


def github_url(path: str) -> str:
    return f"https://github.com/usnistgov/macos_security/blob/{SOURCE_BRANCH}/{path}"


def heading_anchors(markdown: str) -> dict[str, str]:
    """Heading ids for a page's top-level symbols, as Starlight generates them."""
    anchors: dict[str, str] = {}
    seen: dict[str, int] = {}
    in_fence = False
    for line in markdown.split("\n"):
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        match = re.match(r"^(#{2,6}) (.+)$", line)
        if in_fence or not match:
            continue
        text = match.group(2).replace("`", "")
        slug = re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        if count:
            slug = f"{slug}-{count}"
        if len(match.group(1)) == 3:
            anchors.setdefault(text, slug)
    return anchors


def link_between(source: ModuleDoc, target: ModuleDoc, anchor: str | None = None) -> str:
    """Relative URL from one generated page to another."""
    path = posixpath.relpath(target.url_dir or ".", source.url_dir or ".")
    url = "" if path == "." else path + "/"
    return url + (f"#{anchor}" if anchor else "")


def find_symbol(name: str, dotted: str, depth: int = 0) -> tuple[ModuleDoc, str | None] | None:
    """Follow imports from `dotted` to the page (and heading) that defines `name`."""
    module = MODULES.get(dotted)
    if module is None or depth > 10:
        return None
    if name in module.anchors:
        return module, module.anchors[name]
    if name in module.imports:
        origin, original = module.imports[name]
        submodule = MODULES.get(f"{origin}.{original}")
        if submodule is not None:
            return submodule, None
        return find_symbol(original, origin, depth + 1)
    if name in module.names:
        return module, None
    return None


def undocumented_source(name: str, module: ModuleDoc) -> str | None:
    """Source file for a name imported from a part of mscp that has no page."""
    if name not in module.imports:
        return None
    origin, original = module.imports[name]
    for dotted in (f"{origin}.{original}", origin):
        base = "src/" + dotted.replace(".", "/")
        for path in (f"{base}.py", f"{base}/__init__.py"):
            if path in SOURCE_FILES:
                return path
    return None


def render_export(module: ModuleDoc, name: str) -> str:
    found = find_symbol(name, module.module_dotted)
    if found is None or found[0].name_is_private:
        # No page to point at (generate/, cli.py), so link to the code instead.
        path = undocumented_source(name, module)
        return f"[`{name}`]({github_url(path)})" if path else f"`{name}`"
    target, anchor = found
    if target is module and anchor is None:
        return f"`{name}`"
    return f"[`{name}`]({link_between(module, target, anchor)})"


def table_cell(text: str | None) -> str:
    return rst_literals(first_sentence(text)).replace("|", "\\|")


def symbol_summary(target: ModuleDoc, name: str) -> str:
    """First sentence of what `name` is documented as on its own page."""
    for item in (*target.classes, *target.functions):
        if item.name == name:
            return table_cell(item.docstring)
    for constant in target.constants:
        if constant.name == name:
            return table_cell(constant.comment)
    return ""


def contents_summary(module: ModuleDoc) -> str:
    """Stand-in description for a module that has no docstring of its own."""
    groups = sorted(
        (("Classes", module.classes), ("Functions", module.functions)),
        key=lambda group: -len(group[1]),
    )
    found: list[str] = []
    for label, items in groups:
        if not items:
            continue
        shown = ", ".join(f"`{item.name}`" for item in items[:4])
        extra = len(items) - 4
        found.append(f"{label}: {shown}" + (f" and {extra} more" if extra > 0 else ""))
    return ". ".join(found) + "." if found else ""


def undocumented_summary(name: str, path: str, module: ModuleDoc) -> str:
    """Docstring summary for a name whose file is skipped and has no page."""
    try:
        tree = ast.parse(read_file(path))
    except (subprocess.CalledProcessError, SyntaxError):
        return ""
    original = module.imports[name][1]
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == original:
                return table_cell(ast.get_docstring(node))
    # Not defined inside the file, so the name is the module itself.
    return table_cell(ast.get_docstring(tree))


def render_exports(module: ModuleDoc) -> list[str]:
    """Table of a package's `__all__`: each name, where it lives, what it is."""
    top = MODULE_PREFIX.rstrip(".")
    rows = ["| Name | Defined in | Description |", "| --- | --- | --- |"]
    for name in module.exports:
        found = find_symbol(name, module.module_dotted)
        home, summary = "", ""
        if found is not None and not found[0].name_is_private:
            home = found[0].module_dotted
            summary = symbol_summary(found[0], name)
        else:
            path = undocumented_source(name, module)
            if path:
                home = path.removeprefix("src/").removesuffix(".py")
                home = home.removesuffix("/__init__").replace("/", ".")
                summary = undocumented_summary(name, path, module)
        home = home.removeprefix(top + ".")
        rows.append(f"| {render_export(module, name)} | {f'`{home}`' if home else ''} | {summary} |")
    return rows


def render_children(module: ModuleDoc) -> list[str]:
    """Table of the modules and subpackages directly inside a package."""
    children = sorted(
        (
            child
            for child in MODULES.values()
            if child is not module
            and child.module_dotted.rpartition(".")[0] == module.module_dotted
            and not child.name_is_private
        ),
        key=lambda child: child.module_dotted,
    )
    if not children:
        return []
    rows = ["## Modules", "", "| Module | Description |", "| --- | --- |"]
    for child in children:
        label = child.module_dotted.rpartition(".")[2]
        summary = table_cell(child.module_docstring) or contents_summary(child)
        rows.append(f"| [`{label}`]({link_between(module, child)}) | {summary} |")
    rows.append("")
    return rows


def render_module(module: ModuleDoc) -> str:
    description = rst_literals(first_sentence(module.module_docstring)) or (
        f"API reference for `{module.module_dotted}`."
    )
    # Top-level package index gets the group label as its title.
    top_level_dotted = MODULE_PREFIX.rstrip(".")
    title = (
        "mSCP 2.0 API Reference"
        if module.module_dotted == top_level_dotted
        else module.module_dotted
    )

    # Groups (directory index pages) sort before flat module pages in the sidebar.
    sidebar_order = 0 if module.is_init else 1
    # The sidebar group already names the package, so drop the dotted prefix.
    sidebar_label = "Overview" if module.is_init else module.module_dotted.rsplit(".", 1)[-1]

    source_dir, _, source_file = (SOURCE_PREFIX + module.rel_path).rpartition("/")

    parts: list[str] = [
        "---",
        f"title: {title}",
        f'description: "{md_escape_frontmatter(description)}"',
        "sidebar:",
        f"  order: {sidebar_order}",
        f"  label: {sidebar_label}",
    ]
    # Methods sit at heading level 5, below Starlight's default outline depth.
    if any(cls.methods for cls in module.classes):
        parts += ["tableOfContents:", "  maxHeadingLevel: 5"]
    parts += [
        "---",
        "",
        # Styled by .api-source in src/styles/custom.css.
        '<div class="api-source not-content">'
        '<div class="api-source-file"><span class="api-source-label">Source</span>'
        f'<code class="api-source-path"><span>{source_dir}/</span><strong>{source_file}</strong></code></div>'
        f'<a class="api-source-link" href="{github_url(SOURCE_PREFIX + module.rel_path)}">View on GitHub</a>'
        "</div>",
        "",
    ]
    if module.module_docstring:
        parts.append(render_docstring(module.module_docstring))
        parts.append("")

    if module.is_init:
        parts += render_children(module)

    if module.exports:
        parts.append("## Re-exports (`__all__`)")
        parts.append("")
        if module.is_init and MODULES:
            parts += render_exports(module)
        else:
            parts.append(", ".join(render_export(module, name) for name in module.exports))
        parts.append("")

    if module.constants:
        parts.append("## Constants")
        parts.append("")
        for constant in module.constants:
            parts += [f"### {constant.name}", "", "```python", constant.declaration, "```", ""]
            if constant.comment:
                parts += [rst_literals(constant.comment), ""]

    if module.classes:
        parts.append("## Classes")
        parts.append("")
        for cls in module.classes:
            parts.append(render_class(cls, heading_level=3))
            parts.append("")

    if module.functions:
        parts.append("## Functions")
        parts.append("")
        for func in module.functions:
            parts.append(render_function(func, heading_level=3))
            parts.append("")

    if not (
        module.classes
        or module.functions
        or module.constants
        or module.module_docstring
        or module.exports
    ):
        parts.append("_This module exposes no public API surface._")
        parts.append("")

    return "\n".join(parts).rstrip() + "\n"


def output_path_for(module: ModuleDoc) -> Path:
    rel = Path(module.rel_path)
    if rel.name == "__init__.py":
        # Subpackage index page lives at <pkg>/index.md
        if rel.parent == Path("."):
            return OUTPUT_DIR / "index.md"
        return OUTPUT_DIR / rel.parent / "index.md"
    return OUTPUT_DIR / rel.with_suffix(".md")


def write_landing_page() -> None:
    """Augment the top-level index page with a list of sibling modules."""
    landing = OUTPUT_DIR / "index.md"
    module_links = "\n".join(
        f"- [`{p.stem}`]({p.stem}/)"
        for p in sorted(OUTPUT_DIR.glob("*.md"))
        if p.name != "index.md"
    )
    addition = "\n## Modules\n\n" + module_links + "\n" if module_links else ""

    if landing.exists():
        existing = landing.read_text().rstrip() + "\n"
        if "## Modules" in existing or not addition:
            return
        landing.write_text(existing + addition)
        return

    landing.write_text(
        "---\n"
        "title: mSCP 2.0 API Reference\n"
        'description: "Python API reference for the mscp 2.0 classes package, generated from docstrings on the main branch."\n'
        "---\n\n"
        f"Reference for the `{MODULE_PREFIX.rstrip('.')}` package on the "
        f"`{SOURCE_BRANCH}` branch. These pages are generated directly from "
        "the source docstrings — run `python3 scripts/gen_api_docs.py` to "
        "regenerate.\n"
        + addition
    )


def main() -> int:
    if not (REPO_ROOT / ".git").exists():
        print(f"error: {REPO_ROOT} is not a git repository", file=sys.stderr)
        return 1

    try:
        files = list_python_files()
    except subprocess.CalledProcessError as exc:
        print(f"error: failed to list files on {SOURCE_BRANCH}: {exc.stderr}", file=sys.stderr)
        return 1

    if not files:
        print(f"error: no Python files found under {SOURCE_PREFIX} on {SOURCE_BRANCH}", file=sys.stderr)
        return 1

    if OUTPUT_DIR.exists():
        shutil.rmtree(OUTPUT_DIR)
    OUTPUT_DIR.mkdir(parents=True)

    modules: list[ModuleDoc] = []
    for rel in files:
        try:
            source = read_file(rel)
        except subprocess.CalledProcessError as exc:
            print(f"warning: could not read {rel}: {exc.stderr}", file=sys.stderr)
            continue
        try:
            module = parse_module(rel, source)
        except SyntaxError as exc:
            print(f"warning: skipping {rel} (syntax error: {exc})", file=sys.stderr)
            continue
        modules.append(module)

    # Overview pages link to their neighbours, so every module has to be
    # parsed and its heading ids known before any page is written.
    MODULES.update({module.module_dotted: module for module in modules})
    for module in modules:
        module.anchors = heading_anchors(render_module(module))

    written = 0
    for module in modules:
        out_path = output_path_for(module)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_module(module))
        written += 1
        print(f"wrote {out_path.relative_to(REPO_ROOT)}")

    write_landing_page()
    print(f"\nGenerated {written} module pages in {OUTPUT_DIR.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
