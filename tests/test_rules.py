from textwrap import dedent

import pytest

from codeguard import scan_source


def rule_ids(source: str):
    return sorted(f.rule_id for f in scan_source(dedent(source)))


@pytest.mark.parametrize(
    "source, expected",
    [
        # CG001
        ("eval(user_input)", ["CG001"]),
        ("exec(code)", ["CG001"]),
        ("import ast\nast.literal_eval(text)", []),
        # CG002
        ("import os\nos.system('ls ' + p)", ["CG002"]),
        ("import subprocess\nsubprocess.run(cmd, shell=True)", ["CG002"]),
        ("import subprocess\nsubprocess.run(cmd, shell=flag)", ["CG002"]),
        ("import subprocess\nsubprocess.run(['ls', p], shell=False)", []),
        ("import subprocess\nsubprocess.run(['ls', p])", []),
        ("from subprocess import run\nrun(cmd, shell=True)", ["CG002"]),
        ("import subprocess as sp\nsp.Popen(cmd, shell=True)", ["CG002"]),
        # CG003
        ("import pickle\npickle.loads(blob)", ["CG003"]),
        ("import marshal\nmarshal.load(fh)", ["CG003"]),
        ("import yaml\nyaml.load(text)", ["CG003"]),
        ("import yaml\nyaml.load(text, Loader=yaml.Loader)", ["CG003"]),
        ("import yaml\nyaml.load(text, Loader=yaml.SafeLoader)", []),
        ("import yaml\nyaml.load(text, yaml.SafeLoader)", []),
        ("import yaml\nyaml.safe_load(text)", []),
        ("import json\njson.loads(text)", []),
        # CG005
        ("import hashlib\nhashlib.md5(b'x')", ["CG005"]),
        ("import hashlib\nhashlib.sha1(b'x')", ["CG005"]),
        ("from hashlib import md5\nmd5(b'x')", ["CG005"]),
        ("import hashlib\nhashlib.new('MD5')", ["CG005"]),
        ("import hashlib\nhashlib.sha256(b'x')", []),
        ("import hashlib\nhashlib.md5(b'x', usedforsecurity=False)", []),
        # CG006
        ("cur.execute(f\"SELECT * FROM t WHERE id = {i}\")", ["CG006"]),
        ("cur.execute('SELECT * FROM t WHERE id = ' + i)", ["CG006"]),
        ("cur.execute('SELECT * FROM t WHERE id = %s' % i)", ["CG006"]),
        ("cur.execute('SELECT * FROM t WHERE id = {}'.format(i))", ["CG006"]),
        ("cur.execute('SELECT * FROM t WHERE id = %s', (i,))", []),
        ("cur.execute('SELECT * FROM ' + 't')", []),
        ("cur.execute(f'SELECT 1')", []),
        # CG007
        ("import requests\nrequests.get(url, verify=False)", ["CG007"]),
        ("import requests\nrequests.get(url, verify=True)", []),
        ("import ssl\nctx = ssl._create_unverified_context()", ["CG007"]),
        ("import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False", ["CG007"]),
        ("import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE", ["CG007"]),
        # CG008
        ("import tempfile\ntempfile.mktemp()", ["CG008"]),
        ("import tempfile\ntempfile.mkstemp()", []),
        # CG009
        ("app.run(debug=True)", ["CG009"]),
        ("app.run(debug=False)", []),
        ("app.run()", []),
        # CG010 / CG011
        ("try:\n    f()\nexcept:\n    handle()", ["CG010"]),
        ("try:\n    f()\nexcept Exception:\n    pass", ["CG011"]),
        ("for x in y:\n    try:\n        f()\n    except BaseException:\n        continue", ["CG011"]),
        ("try:\n    f()\nexcept Exception:\n    log()", []),
        ("try:\n    f()\nexcept ValueError:\n    pass", []),
        # CG012
        ("def f(a=[]):\n    pass", ["CG012"]),
        ("def f(*, a={}):\n    pass", ["CG012"]),
        ("async def f(a=set()):\n    pass", ["CG012"]),
        ("def f(a=None, b=(), c=0):\n    pass", []),
    ],
)
def test_rules(source, expected):
    assert rule_ids(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "API_KEY = 'sk-live-abc123'",
        "DB_PASSWORD = 'hunter2'",
        "client_secret = 'abc'",
        "self.token = 'abc123'",
        "config['password'] = 'hunter2'",
        "password: str = 'hunter2'",
        "connect(host='db', password='hunter2')",
    ],
)
def test_hardcoded_credentials_flagged(source):
    assert rule_ids(source) == ["CG004"]


@pytest.mark.parametrize(
    "source",
    [
        "import os\npassword = os.environ['DB_PASSWORD']",
        "password = ''",
        "password = '<your-password-here>'",
        "token_type = 'bearer'",
        "password_hash = 'abc'",
        "monkey = 'banana'",
        "connect(password=get_password())",
        "password = None",
    ],
)
def test_credentials_not_flagged(source):
    assert rule_ids(source) == []


def test_finding_details():
    (finding,) = scan_source("x = 1\n\nresult = eval(data)\n", path="demo.py")
    assert finding.rule_id == "CG001"
    assert finding.path == "demo.py"
    assert finding.line == 3
    assert finding.column == 10
    assert finding.snippet == "result = eval(data)"
    assert str(finding.severity) == "high"


def test_nested_calls_are_all_visited():
    ids = rule_ids("import hashlib\nprint(hashlib.md5(eval(x)).hexdigest())")
    assert ids == ["CG001", "CG005"]


def test_syntax_error_reported_as_cg000():
    (finding,) = scan_source("def broken(:\n    pass\n", path="bad.py")
    assert finding.rule_id == "CG000"
    assert finding.line == 1
    assert "could not parse" in finding.message


def test_ignore_rules_argument():
    assert scan_source("eval(x)", ignore_rules=["cg001"]) == []


class TestSuppression:
    def test_bare_ignore_silences_everything_on_the_line(self):
        assert scan_source("eval(x)  # codeguard: ignore") == []

    def test_specific_id_silences_only_that_rule(self):
        src = "import hashlib\nhashlib.md5(eval(x))  # codeguard: ignore[CG001]"
        assert [f.rule_id for f in scan_source(src)] == ["CG005"]

    def test_multiple_ids(self):
        src = "import hashlib\nhashlib.md5(eval(x))  # codeguard: ignore[CG001, cg005]"
        assert scan_source(src) == []

    def test_wrong_id_does_not_suppress(self):
        assert [f.rule_id for f in scan_source("eval(x)  # codeguard: ignore[CG002]")] == ["CG001"]

    def test_comment_only_applies_to_its_own_line(self):
        src = "# codeguard: ignore\neval(x)"
        assert [f.rule_id for f in scan_source(src)] == ["CG001"]
