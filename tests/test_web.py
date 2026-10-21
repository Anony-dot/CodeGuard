import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from backend.main import MAX_CODE_CHARS, app  # noqa: E402

client = TestClient(app)


def test_health():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_rules_endpoint_lists_every_rule():
    res = client.get("/api/rules")
    assert res.status_code == 200
    rules = res.json()
    assert [r["id"] for r in rules] == [f"CG{n:03d}" for n in range(13)]
    assert {"id", "title", "severity", "description", "fix"} <= set(rules[0])


def test_scan_finds_issues():
    res = client.post("/api/scan", json={"code": "eval(x)\ndef f(a=[]):\n    pass\n", "filename": "demo.py"})
    assert res.status_code == 200
    data = res.json()
    assert data["filename"] == "demo.py"
    assert data["lines"] == 3
    assert data["total"] == 2
    assert data["by_severity"] == {"high": 1, "medium": 0, "low": 1}
    first = data["findings"][0]
    assert first["rule_id"] == "CG001"
    assert first["line"] == 1
    assert first["fix"]


def test_scan_clean_code():
    res = client.post("/api/scan", json={"code": "print('hello')\n"})
    assert res.status_code == 200
    assert res.json()["total"] == 0


def test_scan_syntax_error_is_a_finding_not_a_crash():
    res = client.post("/api/scan", json={"code": "def broken(:\n"})
    assert res.status_code == 200
    assert [f["rule_id"] for f in res.json()["findings"]] == ["CG000"]


def test_ignore_rules():
    res = client.post("/api/scan", json={"code": "eval(x)", "ignore_rules": ["cg001"]})
    assert res.json()["total"] == 0


def test_unknown_ignore_rule_rejected():
    res = client.post("/api/scan", json={"code": "eval(x)", "ignore_rules": ["CG999"]})
    assert res.status_code == 400
    assert "CG999" in res.json()["detail"]


def test_empty_code_rejected():
    res = client.post("/api/scan", json={"code": "   \n"})
    assert res.status_code == 400


def test_oversized_code_rejected():
    res = client.post("/api/scan", json={"code": "x = 1\n" * MAX_CODE_CHARS})
    assert res.status_code == 413


def test_missing_code_field_is_422():
    assert client.post("/api/scan", json={}).status_code == 422


def test_frontend_is_served():
    page = client.get("/")
    assert page.status_code == 200
    assert "CodeGuard" in page.text
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
