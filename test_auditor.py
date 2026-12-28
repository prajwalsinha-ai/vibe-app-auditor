import json
import subprocess
import sys
from pathlib import Path

from auditor import scan, score

HERE = Path(__file__).parent


def ids(path):
    findings, routes = scan(path)
    return findings, routes, {f["id"] for f in findings}


def test_vulnerable_example_flags_big_holes():
    findings, routes, found = ids(HERE / "examples" / "vulnerable")
    assert {"SQLI", "EVAL", "SECRET", "NOAUTH"} <= found
    assert routes and routes[0]["route"] == "/admin/delete-user"
    assert score(findings) < 50


def test_safe_example_is_clean():
    findings, routes, found = ids(HERE / "examples" / "safe")
    assert findings == []
    assert score(findings) == 100
    assert routes[0]["auth_hint"] is True


def test_each_rule_fires(tmp_path):
    code = tmp_path / "x.js"
    code.write_text(
        "el.innerHTML = userInput;\n"
        "fetch(req.query.url);\n"
        "const h = md5(password);\n"
        "app.use(cors());\n"
    )
    _, _, found = ids(tmp_path)
    assert {"XSS", "SSRF", "CRYPTO", "CORS"} <= found


def test_python_rules(tmp_path):
    code = tmp_path / "x.py"
    code.write_text(
        "import pickle, requests\n"
        "data = pickle.loads(blob)\n"
        "requests.get(url, verify=False)\n"
        "if password == stored:\n    pass\n"
    )
    _, _, found = ids(tmp_path)
    assert {"DESER", "TLS", "AUTH"} <= found


def test_skips_node_modules(tmp_path):
    bad = tmp_path / "node_modules"
    bad.mkdir()
    (bad / "x.js").write_text("eval(x)\n")
    findings, _, _ = ids(tmp_path)
    assert findings == []


def test_cli_demo_and_json():
    out = subprocess.run([sys.executable, "auditor.py", "demo", "--json"],
                         cwd=HERE, capture_output=True, text=True)
    assert out.returncode == 0
    data = json.loads(out.stdout)
    assert data["findings"] and data["routes"]


def test_strict_exit_codes():
    bad = subprocess.run([sys.executable, "auditor.py", "scan",
                          "examples/vulnerable", "--strict"],
                         cwd=HERE, capture_output=True, text=True)
    good = subprocess.run([sys.executable, "auditor.py", "scan",
                           "examples/safe", "--strict"],
                          cwd=HERE, capture_output=True, text=True)
    assert bad.returncode == 1
    assert good.returncode == 0


def test_proof_and_fix_present():
    findings, _, _ = ids(HERE / "examples" / "vulnerable")
    assert all(f["proof"] and f["fix"] and f["line"] > 0 for f in findings)
