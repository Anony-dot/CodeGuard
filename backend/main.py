"""CodeGuard web backend (FastAPI).

Exposes the CodeGuard scanner as a JSON API and serves the frontend/ folder.

Run from the project root:
    uvicorn backend.main:app --reload
Then open http://127.0.0.1:8000  (interactive API docs: /docs)
"""

from pathlib import Path
from typing import List

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from codeguard import RULES, __version__, scan_source

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
MAX_CODE_CHARS = 200_000  # the scanner never runs the code, but keep requests bounded

app = FastAPI(
    title="CodeGuard API",
    version=__version__,
    description="Scan Python source code for security and quality issues.",
)


class ScanRequest(BaseModel):
    code: str = Field(..., description="Python source code to analyse")
    filename: str = Field("snippet.py", max_length=100, description="Name shown in the results")
    ignore_rules: List[str] = Field(default_factory=list, description="Rule IDs to skip, e.g. ['CG010']")


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/rules")
def list_rules():
    return [
        {
            "id": rule.id,
            "title": rule.title,
            "severity": str(rule.severity),
            "description": rule.description,
            "fix": rule.remediation,
        }
        for rule in RULES.values()
    ]


@app.post("/api/scan")
def scan(request: ScanRequest):
    if not request.code.strip():
        raise HTTPException(status_code=400, detail="Please provide some code to scan.")
    if len(request.code) > MAX_CODE_CHARS:
        raise HTTPException(
            status_code=413,
            detail=f"Code is too large (limit is {MAX_CODE_CHARS:,} characters).",
        )

    ignore = [rule.strip().upper() for rule in request.ignore_rules]
    unknown = [rule for rule in ignore if rule not in RULES]
    if unknown:
        raise HTTPException(status_code=400, detail=f"Unknown rule ID(s): {', '.join(unknown)}")

    findings = scan_source(request.code, request.filename, ignore)

    by_severity = {"high": 0, "medium": 0, "low": 0}
    results = []
    for finding in findings:
        by_severity[str(finding.severity)] += 1
        item = finding.to_dict()
        item["fix"] = RULES[finding.rule_id].remediation
        results.append(item)

    return {
        "filename": request.filename,
        "lines": len(request.code.splitlines()),
        "total": len(results),
        "by_severity": by_severity,
        "findings": results,
    }


app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(FRONTEND_DIR / "index.html")
