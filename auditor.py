#!/usr/bin/env python3
"""Audit your own vibe coded app for common security holes.

Reads source code only. It maps routes and flags risky patterns with
file, line and a proof snippet. It never attacks a live site.
"""
import argparse
import json
import re
import sys
from pathlib import Path

EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".rb", ".go", ".java"}
SKIP = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build"}

# id, severity, title, pattern, fix
RULES = [
    ("SQLI", "critical", "SQL built with string formatting",
     r"(execute|query|raw)\s*\([^)]*(%|\+|\.format\(|f['\"]|\$\{)",
     "Use parameterised queries with placeholders."),
    ("CMDI", "critical", "Shell command built from input",
     r"(os\.system|subprocess\.(call|run|Popen).*shell\s*=\s*True|exec\(|execSync\(|child_process)",
     "Avoid the shell. Pass arguments as a list and allowlist values."),
    ("EVAL", "critical", "eval or Function on dynamic code",
     r"\b(eval|exec)\s*\(|new Function\s*\(",
     "Remove eval. Parse data with json.loads or a real parser."),
    ("SECRET", "critical", "Hardcoded secret in source",
     r"(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
     "Move it to an environment variable and rotate the exposed value."),
    ("XSS", "high", "Unsanitised HTML injection",
     r"(innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(|v-html)",
     "Render text, or sanitise with a trusted library before injecting HTML."),
    ("AUTH", "high", "Password compared in plain text",
     r"(password|passwd)\s*==|==\s*.*(password|passwd)",
     "Store a password hash and compare with a constant time check."),
    ("DEBUG", "high", "Debug mode left on",
     r"(debug\s*=\s*True|DEBUG\s*=\s*True|app\.run\([^)]*debug)",
     "Turn debug off outside your own machine."),
    ("CORS", "medium", "CORS allows every origin",
     r"(allow_origins\s*=\s*\[['\"]\*|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*|cors\(\))",
     "Allow only your own frontend origins."),
    ("SSRF", "high", "Server fetches a user supplied URL",
     r"(requests\.(get|post)|fetch|axios\.get|urllib\.request\.urlopen)\s*\([^)]*(request\.|req\.|params|query|input)",
     "Allowlist hosts and block private IP ranges before fetching."),
    ("PATH", "high", "File path built from user input",
     r"(open|send_file|readFile|createReadStream)\s*\([^)]*(request\.|req\.|params|query|input|\+)",
     "Resolve the path and check it stays inside the allowed folder."),
    ("DESER", "critical", "Unsafe deserialisation",
     r"(pickle\.loads?|yaml\.load\s*\((?!.*Loader)|marshal\.loads|unserialize\()",
     "Use json, or yaml.safe_load. Never unpickle untrusted data."),
    ("CRYPTO", "medium", "Weak hash for security data",
     r"\b(md5|sha1)\s*\(",
     "Use sha256 for checksums and a password hash for passwords."),
    ("TLS", "high", "TLS verification disabled",
     r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)",
     "Keep certificate verification on."),
    ("RANDOM", "medium", "Predictable random used near security",
     r"(random\.random|Math\.random).{0,60}(token|otp|code|session|password)",
     "Use the secrets module or crypto.randomBytes for tokens and codes."),
]

ROUTE = re.compile(
    r"""(?:@\w+\.(?:route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]"""
    r"""|(?:app|router)\.(?:get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"])"""
)
AUTH_HINT = re.compile(r"(login_required|require_auth|auth|jwt|session|permission|Depends)", re.I)
SENSITIVE_ROUTE = re.compile(r"(admin|delete|user|account|payment|settings|profile)", re.I)


def iter_files(root):
    root = Path(root)
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if any(part in SKIP for part in p.parts):
            continue
        if p.is_file() and p.suffix in EXTS:
            yield p


def scan(root):
    findings, routes = [], []
    for path in iter_files(root):
        try:
            lines = path.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            for rid, sev, title, pattern, fix in RULES:
                if re.search(pattern, line, re.I):
                    findings.append({
                        "id": rid, "severity": sev, "title": title,
                        "file": str(path), "line": i,
                        "proof": line.strip()[:160], "fix": fix,
                    })
            m = ROUTE.search(line)
            if m:
                route = m.group(1) or m.group(2)
                window = "\n".join(lines[max(0, i - 4): i + 3])
                routes.append({"route": route, "file": str(path), "line": i,
                               "auth_hint": bool(AUTH_HINT.search(window))})
                if SENSITIVE_ROUTE.search(route) and not AUTH_HINT.search(window):
                    findings.append({
                        "id": "NOAUTH", "severity": "high",
                        "title": "Sensitive route with no auth check nearby",
                        "file": str(path), "line": i,
                        "proof": line.strip()[:160],
                        "fix": "Require login and check the user owns this record.",
                    })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"]))
    return findings, routes


def score(findings):
    penalty = {"critical": 25, "high": 12, "medium": 5, "low": 2}
    return max(0, 100 - sum(penalty[f["severity"]] for f in findings))


def report(findings, routes):
    print(f"Attack surface: {len(routes)} routes")
    for r in routes:
        print(f"  {r['route']}  auth hint: {'yes' if r['auth_hint'] else 'no'}")
    print(f"\nScore: {score(findings)}/100   Findings: {len(findings)}")
    for f in findings:
        print(f"\n[{f['severity'].upper()}] {f['id']} {f['title']}")
        print(f"  {f['file']}:{f['line']}")
        print(f"  proof: {f['proof']}")
        print(f"  fix: {f['fix']}")
    if not findings:
        print("\nNo known risky patterns found. This is not a guarantee of safety.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Audit your own app source for security holes.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "demo"):
        p = sub.add_parser(name)
        if name == "scan":
            p.add_argument("path")
        p.add_argument("--json", action="store_true")
        p.add_argument("--strict", action="store_true", help="exit 1 on critical or high")
    args = ap.parse_args(argv)
    target = Path(__file__).parent / "examples" / "vulnerable" if args.cmd == "demo" else args.path
    findings, routes = scan(target)
    if args.json:
        print(json.dumps({"score": score(findings), "routes": routes,
                          "findings": findings}, indent=2))
    else:
        report(findings, routes)
    if args.strict and any(f["severity"] in ("critical", "high") for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
