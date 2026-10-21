# CodeGuard

A lightweight static analyzer that scans Python code for security and quality issues.
It parses each file with Python's `ast` module, so it never executes the code it checks, and it has **no runtime dependencies**.

## Install

```bash
pip install -e .            # installs the `codeguard` command
pip install -e ".[dev]"     # also installs pytest
```

Requires Python 3.9+. You can also run it without installing: `python -m codeguard ...`.

## Usage

```bash
codeguard scan                       # scan the current directory
codeguard scan src/ app.py           # scan specific paths
codeguard scan --format json -o report.json
codeguard scan --min-severity medium --fail-on high
codeguard scan --ignore CG010,CG012 --exclude migrations --exclude 'test_*.py'
codeguard rules                      # list every rule with its fix
```

Try it on the bundled demo, which triggers every rule:

```bash
codeguard scan examples/vulnerable.py
```

Sample output:

```
examples/vulnerable.py
  20:12  HIGH    CG001  Use of eval/exec: eval() executes arbitrary code
      > return eval(expression)
      fix: Use ast.literal_eval for literals, or a dispatch table / parser for anything richer.

Scanned 1 file: 1 issue found (1 high).
```

### Options for `scan`

| Option | Meaning |
| --- | --- |
| `-f, --format {text,json}` | Output format (default `text`). |
| `--min-severity LEVEL` | Hide findings below `low`, `medium` or `high` (default `low`). |
| `--fail-on {low,medium,high,never}` | Exit with status 1 if a finding at or above this level exists (default `low`). |
| `--ignore RULES` | Comma-separated rule IDs to skip. Repeatable. |
| `--exclude PATTERN` | File or directory name glob to skip. Repeatable. |
| `--no-hints` | Omit the "fix:" lines in text output. |
| `--no-color` | Disable colour (also honours `NO_COLOR`). |
| `-o, --output FILE` | Write the report to a file. |

Directories such as `.git`, `venv`, `.venv`, `node_modules`, `__pycache__`, `build` and `dist` are skipped automatically. Files named explicitly on the command line are always scanned.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings at or above the `--fail-on` level. |
| `1` | At least one such finding. |
| `2` | Usage error (unknown rule ID, missing path, unwritable output file). |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| CG000 | medium | File could not be parsed (syntax error) |
| CG001 | high | `eval()` / `exec()` |
| CG002 | high | `os.system`, `os.popen`, `subprocess.*(shell=True)` |
| CG003 | high | `pickle`, `marshal`, `shelve`, `dill`, `yaml.load` without a safe loader |
| CG004 | high | Hardcoded passwords, tokens, API keys (assignments and keyword arguments) |
| CG005 | medium | MD5 / SHA-1 (`hashlib.md5`, `hashlib.sha1`, `hashlib.new("md5")`) |
| CG006 | high | SQL built with f-strings, `%`, `+` or `.format()` passed to `execute()` |
| CG007 | medium | `verify=False`, unverified SSL contexts, `check_hostname = False`, `CERT_NONE` |
| CG008 | medium | `tempfile.mktemp()` |
| CG009 | medium | `app.run(debug=True)` |
| CG010 | low | Bare `except:` |
| CG011 | low | `except Exception: pass` (swallowed errors) |
| CG012 | low | Mutable default arguments |

Import aliases are resolved, so `from subprocess import run as go; go(cmd, shell=True)` is still caught.

## Suppressing findings

Add a comment on the line the finding is reported on:

```python
os.system(cmd)  # codeguard: ignore            <- silences every rule on this line
os.system(cmd)  # codeguard: ignore[CG002]     <- silences only CG002
```

For a statement that spans several lines, put the comment on its first line.

## Web app (frontend + backend)

The same scanner is available through a browser. The **backend** is a FastAPI app (`backend/main.py`) that wraps the `codeguard` package in a JSON API; the **frontend** (`frontend/`) is plain HTML, CSS and JavaScript that calls that API and the backend serves it.

```bash
pip install -e .
pip install -r requirements.txt
uvicorn backend.main:app --reload
```

Open <http://127.0.0.1:8000>, paste or upload a `.py` file and press **Scan code** (or Ctrl+Enter). Click a result to jump to its line. Interactive API docs are at <http://127.0.0.1:8000/docs>.

```
Browser (frontend/)  --POST /api/scan-->  FastAPI (backend/main.py)  -->  codeguard.scan_source()
  index.html, style.css, app.js  <--JSON--
```

| Endpoint | Purpose |
| --- | --- |
| `POST /api/scan` | Body `{"code": "...", "filename": "x.py", "ignore_rules": []}`; returns findings and severity counts. |
| `GET /api/rules` | Every rule with its severity, description and fix. |
| `GET /api/health` | Liveness check. |

The code you submit is only parsed, never executed. Requests are limited to 200,000 characters.

## Use as a library

```python
from codeguard import scan_source, scan_paths, Severity

findings = scan_source("eval(x)", path="snippet.py")
print(findings[0].rule_id, findings[0].line)   # CG001 1

result = scan_paths(["src"], ignore_rules=["CG012"], exclude=["migrations"])
print(result.files_scanned, result.counts_by_severity())
serious = result.at_least(Severity.HIGH).findings
```

## Project layout

```
codeguard/
  models.py      Severity and Finding
  rules.py       rule catalogue + the AST visitor
  scanner.py     file discovery, suppression comments, ScanResult
  reporters.py   text / JSON / rule-list output
  cli.py         argparse command-line interface
backend/         FastAPI web API (main.py)
frontend/        index.html, style.css, app.js
tests/           pytest suite (engine, CLI and web API)
examples/        deliberately insecure sample file
```

## Adding a rule

1. Add a `RuleInfo` entry to `RULES` in `codeguard/rules.py` (ID, severity, description, fix).
2. Detect it in `SecurityVisitor` (usually in `visit_Call` or `visit_Assign`) and call `self.report("CGxxx", node, "detail")`.
3. Add cases to `tests/test_rules.py`.

## Limitations

CodeGuard is a fast, heuristic first line of defence, not a replacement for a full tool like Bandit or a security review.

- It works on one file at a time and does no data-flow analysis. For example, SQL assembled in one variable and executed later is not caught.
- `CG004` is name-based, so it can miss secrets stored under unusual names and can flag harmless constants; use a suppression comment for those.
- Suppression comments are matched by regex on the reported line, so a comment-like string on that line would also match.

## Development

```bash
pip install -e ".[dev]"
pytest
codeguard scan codeguard tests      # CodeGuard scans itself cleanly
```
