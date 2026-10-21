"use strict";

// ---- Sample code (an array of lines avoids template-literal escaping issues) ----
const SAMPLE = [
  "import hashlib",
  "import os",
  "import pickle",
  "import subprocess",
  "import requests",
  "",
  'API_KEY = "sk-live-1234567890abcdef"',
  "",
  "",
  "def run(expression, path):",
  "    result = eval(expression)",
  '    os.system("ls " + path)',
  '    subprocess.run("ls " + path, shell=True)',
  "    return result",
  "",
  "",
  "def load(blob):",
  "    return pickle.loads(blob)",
  "",
  "",
  "def fingerprint(data):",
  "    return hashlib.md5(data).hexdigest()",
  "",
  "",
  "def find_user(cursor, name):",
  "    cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
  "",
  "",
  "def fetch(url):",
  "    return requests.get(url, verify=False)",
  "",
  "",
  "def add_item(item, items=[]):",
  "    try:",
  "        items.append(item)",
  "    except:",
  "        pass",
  "    return items",
  "",
].join("\n");

// ---- Elements ----
const $ = (id) => document.getElementById(id);
const codeBox = $("code");
const meta = $("meta");
const scanBtn = $("btn-scan");
const summary = $("summary");
const results = $("results");
const filter = $("filter");

const RANK = { low: 1, medium: 2, high: 3 };
let lastResponse = null;
let filename = "snippet.py";

// ---- Helpers ----
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // textContent: user code can never inject HTML
  return node;
}

function updateMeta() {
  const lines = codeBox.value === "" ? 0 : codeBox.value.split("\n").length;
  meta.textContent = lines + (lines === 1 ? " line" : " lines");
}

function showMessage(node) {
  results.replaceChildren(node);
}

function jumpToLine(line) {
  const lines = codeBox.value.split("\n");
  let start = 0;
  for (let i = 0; i < line - 1 && i < lines.length; i++) start += lines[i].length + 1;
  const end = start + (lines[line - 1] || "").length;
  codeBox.focus();
  codeBox.setSelectionRange(start, end);
  const lineHeight = parseFloat(getComputedStyle(codeBox).lineHeight) || 21;
  codeBox.scrollTop = Math.max(0, (line - 3) * lineHeight);
}

// ---- Rendering ----
function renderSummary(data) {
  summary.replaceChildren(
    el("span", "chip total", data.total + (data.total === 1 ? " issue" : " issues")),
    el("span", "chip high", data.by_severity.high + " high"),
    el("span", "chip medium", data.by_severity.medium + " medium"),
    el("span", "chip low", data.by_severity.low + " low")
  );
  summary.hidden = false;
}

function renderFinding(f) {
  const card = el("div", "finding " + f.severity);
  card.title = "Click to jump to line " + f.line;
  card.tabIndex = 0;

  const head = el("div", "finding-head");
  head.append(
    el("span", "badge " + f.severity, f.severity),
    el("span", "rule-id", f.rule_id),
    el("span", "where", "line " + f.line + ", col " + f.column)
  );
  card.append(head, el("p", "finding-title", f.title), el("p", "finding-msg", f.message));
  if (f.snippet) card.append(el("pre", "snippet", f.snippet));

  const fix = el("p", "fix");
  fix.append(el("strong", "", "How to fix: "), document.createTextNode(f.fix));
  card.append(fix);

  card.addEventListener("click", () => jumpToLine(f.line));
  card.addEventListener("keydown", (e) => {
    if (e.key === "Enter") jumpToLine(f.line);
  });
  return card;
}

function render() {
  if (!lastResponse) return;
  renderSummary(lastResponse);

  if (lastResponse.total === 0) {
    showMessage(el("div", "ok-box", "No issues found in " + lastResponse.lines + " lines. Nice work!"));
    return;
  }

  const minRank = Number(filter.value);
  const visible = lastResponse.findings.filter((f) => RANK[f.severity] >= minRank);
  if (visible.length === 0) {
    showMessage(el("p", "empty", "No issues at this severity. Change the filter to see the rest."));
    return;
  }
  results.replaceChildren(...visible.map(renderFinding));
}

// ---- Scanning ----
async function scan() {
  const code = codeBox.value;
  if (!code.trim()) {
    summary.hidden = true;
    lastResponse = null;
    showMessage(el("div", "error-box", "Please paste or upload some Python code first."));
    return;
  }

  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code, filename: filename }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = typeof body.detail === "string" ? body.detail : "The server rejected the request.";
      throw new Error(detail);
    }
    lastResponse = body;
    render();
  } catch (err) {
    summary.hidden = true;
    lastResponse = null;
    showMessage(el("div", "error-box", "Scan failed: " + err.message));
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan code";
  }
}

// ---- Events ----
scanBtn.addEventListener("click", scan);
filter.addEventListener("change", render);
codeBox.addEventListener("input", updateMeta);
codeBox.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    scan();
  }
});

$("btn-sample").addEventListener("click", () => {
  codeBox.value = SAMPLE;
  filename = "sample.py";
  updateMeta();
  scan();
});

$("btn-clear").addEventListener("click", () => {
  codeBox.value = "";
  filename = "snippet.py";
  lastResponse = null;
  summary.hidden = true;
  updateMeta();
  showMessage(el("p", "empty", "Paste some code and press Scan code."));
});

$("file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  codeBox.value = await file.text();
  filename = file.name;
  e.target.value = ""; // allow re-uploading the same file
  updateMeta();
  scan();
});

updateMeta();
