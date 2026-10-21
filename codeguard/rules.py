"""Rule catalogue and the AST visitor that implements every check."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from .models import Finding, Severity


@dataclass(frozen=True)
class RuleInfo:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str


def _rules(*items: RuleInfo) -> Dict[str, RuleInfo]:
    return {r.id: r for r in items}


RULES: Dict[str, RuleInfo] = _rules(
    RuleInfo(
        "CG000",
        "Syntax error",
        Severity.MEDIUM,
        "The file could not be parsed, so none of the other rules were applied to it.",
        "Fix the syntax error, or exclude the file if it is not valid Python 3.",
    ),
    RuleInfo(
        "CG001",
        "Use of eval/exec",
        Severity.HIGH,
        "eval() and exec() run arbitrary code and are a common route to remote code execution.",
        "Use ast.literal_eval for literals, or a dispatch table / parser for anything richer.",
    ),
    RuleInfo(
        "CG002",
        "Shell command execution",
        Severity.HIGH,
        "os.system, os.popen and subprocess calls with shell=True pass a string through the "
        "shell, which enables command injection when any part is user-controlled.",
        "Pass an argument list to subprocess.run and leave shell=False.",
    ),
    RuleInfo(
        "CG003",
        "Unsafe deserialization",
        Severity.HIGH,
        "pickle, marshal, shelve, dill and yaml.load (without a safe loader) can execute code "
        "while loading untrusted data.",
        "Use json, or yaml.safe_load, and never unpickle data you did not produce yourself.",
    ),
    RuleInfo(
        "CG004",
        "Hardcoded credential",
        Severity.HIGH,
        "Passwords, tokens and API keys committed to source control are easily leaked.",
        "Load secrets from environment variables or a secrets manager.",
    ),
    RuleInfo(
        "CG005",
        "Weak hash algorithm",
        Severity.MEDIUM,
        "MD5 and SHA-1 are broken for security purposes such as signatures and password hashing.",
        "Use hashlib.sha256 (or better), and a dedicated KDF such as scrypt/argon2 for passwords.",
    ),
    RuleInfo(
        "CG006",
        "SQL built from strings",
        Severity.HIGH,
        "Queries assembled with f-strings, %, + or str.format are vulnerable to SQL injection.",
        "Use parameterised queries: cursor.execute('... WHERE id = %s', (user_id,)).",
    ),
    RuleInfo(
        "CG007",
        "TLS verification disabled",
        Severity.MEDIUM,
        "Turning off certificate verification lets attackers intercept or alter traffic.",
        "Keep verification on; supply a CA bundle if you use a private certificate authority.",
    ),
    RuleInfo(
        "CG008",
        "Insecure temporary file",
        Severity.MEDIUM,
        "tempfile.mktemp returns a name without creating the file, which is open to race conditions.",
        "Use tempfile.NamedTemporaryFile, tempfile.mkstemp or tempfile.TemporaryDirectory.",
    ),
    RuleInfo(
        "CG009",
        "Debug mode enabled",
        Severity.MEDIUM,
        "Running a web app with debug=True can expose an interactive debugger and stack traces.",
        "Read the debug flag from configuration and keep it off in production.",
    ),
    RuleInfo(
        "CG010",
        "Bare except",
        Severity.LOW,
        "A bare 'except:' also catches KeyboardInterrupt and SystemExit and hides real bugs.",
        "Catch the specific exceptions you expect, or at least 'except Exception'.",
    ),
    RuleInfo(
        "CG011",
        "Swallowed exception",
        Severity.LOW,
        "Catching Exception and doing nothing silently discards errors.",
        "Log the error, re-raise it, or handle it explicitly.",
    ),
    RuleInfo(
        "CG012",
        "Mutable default argument",
        Severity.LOW,
        "A list, dict or set used as a default is created once and shared between calls.",
        "Default to None and create the object inside the function.",
    ),
)

# --------------------------------------------------------------------------- #
# Tables used by the visitor
# --------------------------------------------------------------------------- #

_SUBPROCESS_FUNCS = {
    "subprocess." + name
    for name in ("call", "run", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput")
}
_OS_SHELL_FUNCS = {"os.system", "os.popen"}

_UNSAFE_DESERIALIZERS = {
    "pickle.load",
    "pickle.loads",
    "pickle.Unpickler",
    "cPickle.load",
    "cPickle.loads",
    "marshal.load",
    "marshal.loads",
    "shelve.open",
    "dill.load",
    "dill.loads",
    "jsonpickle.decode",
    "yaml.unsafe_load",
    "yaml.unsafe_load_all",
}
_YAML_LOADERS = {"yaml.load", "yaml.load_all"}
_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}

_WEAK_HASHES = {"md5", "sha1"}
_SQL_EXECUTE_METHODS = {"execute", "executemany", "executescript"}
_UNVERIFIED_TLS_FUNCS = {"ssl._create_unverified_context", "ssl._create_stdlib_context"}

_SECRET_NAME = re.compile(
    r"(^|_)(password|passwd|pwd|secret|secret_?key|client_?secret|api_?key|access_?key|"
    r"private_?key|auth_?token|access_?token|token)$",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- #
# Small AST helpers
# --------------------------------------------------------------------------- #


def _is_str_const(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_dynamic_sql(node: ast.AST) -> bool:
    """True if ``node`` builds a string from a literal plus non-literal parts."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp):
        left, right = node.left, node.right
        if isinstance(node.op, ast.Mod):
            return (_is_str_const(left) or isinstance(left, ast.JoinedStr)) and not isinstance(
                right, ast.Constant
            )
        if isinstance(node.op, ast.Add):
            return (_is_str_const(left) and not isinstance(right, ast.Constant)) or (
                _is_str_const(right) and not isinstance(left, ast.Constant)
            )
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return (
            node.func.attr == "format"
            and _is_str_const(node.func.value)
            and bool(node.args or node.keywords)
        )
    return False


def _is_const(node: Optional[ast.AST], value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _looks_like_placeholder(value: str) -> bool:
    stripped = value.strip()
    return not stripped or stripped.startswith(("<", "${", "{{", "%("))


def _target_names(target: ast.AST) -> List[str]:
    """Names a value is being stored under (``x``, ``obj.x`` or ``d["x"]``)."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Attribute):
        return [target.attr]
    if isinstance(target, ast.Subscript) and _is_str_const(target.slice):
        return [target.slice.value]  # type: ignore[union-attr]
    return []


# --------------------------------------------------------------------------- #
# The visitor
# --------------------------------------------------------------------------- #


class SecurityVisitor(ast.NodeVisitor):
    """Walks a module and records a Finding for every rule violation."""

    def __init__(self, path: str, source: str) -> None:
        self.path = path
        self.lines = source.splitlines()
        self.findings: List[Finding] = []
        self.aliases: Dict[str, str] = {}

    # -- plumbing ----------------------------------------------------------- #

    def report(self, rule_id: str, node: ast.AST, detail: str) -> None:
        info = RULES[rule_id]
        line = getattr(node, "lineno", 1)
        column = getattr(node, "col_offset", 0) + 1
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append(
            Finding(rule_id, info.title, info.severity, self.path, line, column, detail, snippet)
        )

    def resolve(self, node: ast.AST) -> Optional[str]:
        """Dotted name of a Name/Attribute chain with import aliases expanded."""
        parts: List[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.aliases.get(node.id, node.id))
        return ".".join(reversed(parts))

    # -- imports (for alias resolution) ------------------------------------- #

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                root = alias.name.split(".")[0]
                self.aliases[root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if node.level == 0 and module:
            for alias in node.names:
                if alias.name != "*":
                    self.aliases[alias.asname or alias.name] = f"{module}.{alias.name}"
        self.generic_visit(node)

    # -- calls --------------------------------------------------------------- #

    def visit_Call(self, node: ast.Call) -> None:
        name = self.resolve(node.func)
        keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.report("CG001", node, f"{name.split('.')[-1]}() executes arbitrary code")

        if name in _OS_SHELL_FUNCS:
            self.report("CG002", node, f"{name}() runs its argument through the shell")
        elif name in _SUBPROCESS_FUNCS and "shell" in keywords:
            shell = keywords["shell"]
            if _is_const(shell, True):
                self.report("CG002", node, f"{name}() called with shell=True")
            elif not _is_const(shell, False):
                self.report("CG002", node, f"{name}() called with a non-constant shell= value")

        if name in _UNSAFE_DESERIALIZERS:
            self.report("CG003", node, f"{name}() can execute code while loading data")
        elif name in _YAML_LOADERS:
            loader = keywords.get("Loader")
            if loader is None and len(node.args) >= 2:
                loader = node.args[1]
            loader_name = self.resolve(loader) if loader is not None else None
            if loader_name is None or loader_name.split(".")[-1] not in _SAFE_YAML_LOADERS:
                self.report("CG003", node, f"{name}() without a safe Loader can construct arbitrary objects")

        if name in {f"hashlib.{h}" for h in _WEAK_HASHES}:
            if not _is_const(keywords.get("usedforsecurity"), False):
                self.report("CG005", node, f"{name}() is a weak hash algorithm")
        elif name == "hashlib.new" and node.args and _is_str_const(node.args[0]):
            if node.args[0].value.lower() in _WEAK_HASHES:  # type: ignore[attr-defined]
                if not _is_const(keywords.get("usedforsecurity"), False):
                    self.report("CG005", node, f"hashlib.new({node.args[0].value!r}) is a weak hash algorithm")  # type: ignore[attr-defined]

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in _SQL_EXECUTE_METHODS
            and node.args
            and _is_dynamic_sql(node.args[0])
        ):
            self.report("CG006", node, f".{node.func.attr}() receives a query built with string formatting")

        if _is_const(keywords.get("verify"), False):
            self.report("CG007", node, "verify=False disables TLS certificate verification")
        elif name in _UNVERIFIED_TLS_FUNCS:
            self.report("CG007", node, f"{name}() builds a context that skips certificate verification")

        if name == "tempfile.mktemp":
            self.report("CG008", node, "tempfile.mktemp() is vulnerable to race conditions")

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "run"
            and _is_const(keywords.get("debug"), True)
        ):
            self.report("CG009", node, ".run(debug=True) enables the debugger")

        for kw in node.keywords:
            if kw.arg and _SECRET_NAME.search(kw.arg):
                if _is_str_const(kw.value) and not _looks_like_placeholder(kw.value.value):  # type: ignore[attr-defined]
                    self.report("CG004", kw.value, f"literal value passed as {kw.arg!r}")

        self.generic_visit(node)

    # -- assignments ---------------------------------------------------------- #

    def _check_assignment(self, targets: List[ast.AST], value: Optional[ast.AST], node: ast.AST) -> None:
        if value is None:
            return
        for target in targets:
            for name in _target_names(target):
                if (
                    _SECRET_NAME.search(name)
                    and _is_str_const(value)
                    and not _looks_like_placeholder(value.value)  # type: ignore[attr-defined]
                ):
                    self.report("CG004", node, f"literal value assigned to {name!r}")
                if name == "check_hostname" and _is_const(value, False):
                    self.report("CG007", node, "check_hostname = False disables hostname verification")
                if name == "verify_mode" and self.resolve(value) == "ssl.CERT_NONE":
                    self.report("CG007", node, "verify_mode = ssl.CERT_NONE disables certificate verification")

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_assignment(node.targets, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_assignment([node.target], node.value, node)
        self.generic_visit(node)

    # -- exception handling ----------------------------------------------------- #

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self.report("CG010", node, "bare 'except:' catches every exception, including SystemExit")
        else:
            caught = self.resolve(node.type)
            if caught in {"Exception", "BaseException"} and all(
                isinstance(stmt, (ast.Pass, ast.Continue))
                or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
                for stmt in node.body
            ):
                self.report("CG011", node, f"'except {caught}' silently ignores the error")
        self.generic_visit(node)

    # -- function definitions ----------------------------------------------------- #

    def _check_defaults(self, node: ast.AST, args: ast.arguments) -> None:
        defaults = list(args.defaults) + [d for d in args.kw_defaults if d is not None]
        for default in defaults:
            mutable = isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                isinstance(default, ast.Call)
                and self.resolve(default.func) in {"list", "dict", "set"}
            )
            if mutable:
                self.report("CG012", default, "mutable default argument is shared between calls")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_defaults(node, node.args)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_defaults(node, node.args)
        self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._check_defaults(node, node.args)
        self.generic_visit(node)


def analyze(tree: ast.AST, source: str, path: str) -> List[Finding]:
    """Run every rule over an already-parsed module."""
    visitor = SecurityVisitor(path, source)
    visitor.visit(tree)
    return visitor.findings
