# vibe-app-auditor

Hack your own app before someone else does.

AI tools write apps fast, and they leave security holes behind: SQL injection, login bypasses, secrets in code, admin routes with no auth check. This tool reads your app source, maps every route, and flags the risky patterns with the exact file, line and proof snippet, plus how to fix each one.

It is an original, small take on the idea behind AI pentesting tools like Shannon. It does not attack live sites and it needs no API key, Docker or model. It only reads code you point it at, so only scan apps you own.

## Run it

```bash
python3 auditor.py demo
python3 auditor.py scan path/to/your/app
python3 auditor.py scan path/to/your/app --json
python3 auditor.py scan path/to/your/app --strict
```

`--strict` exits with code 1 when a critical or high finding exists, so it works as a CI gate.

## What it checks

- SQL built with string formatting
- Shell commands and eval built from input
- Hardcoded secrets and plain text password checks
- Sensitive routes with no auth check nearby
- Unsanitised HTML injection (XSS)
- Server fetching user supplied URLs (SSRF) and file paths from input
- Unsafe deserialisation, weak hashes, TLS verification off
- CORS open to every origin, debug mode left on
- Predictable random near tokens and codes

Every finding shows severity, file, line, the proof line from your code, and a plain fix. You also get an attack surface list of routes and a score out of 100.

## Demo

`examples/vulnerable` is a small app with real holes. The demo flags SQL injection, eval, a hardcoded key and an unprotected admin route. `examples/safe` shows the same shape written safely and scores 100.

## Limits, honestly

This is static pattern checking, not a full penetration test. It can miss holes that need a running app, real logins or business logic, and it can flag safe code that only looks risky. Treat findings as a fix list to verify, and a clean scan as a good sign, not a guarantee. For a serious launch, still get a real security review.

## Tests

```bash
pip install pytest
python3 -m pytest test_auditor.py -v
```

## Licence

MIT
