# Syntecxhub_SQL_Injection_Scanner

Week 3 Project 1 of my Syntecxhub Cybersecurity Virtual Internship.

A Python scanner that probes web inputs for SQL injection: it sends crafted
requests, detects vulnerability indicators, and reports findings — with
logging, basic concurrency, and rate-limiting, as the task brief requires.

## ⚠️ Legal / ethical use

**Only test targets you own or have explicit permission to test** — DVWA,
your own local apps, or lab environments. Scanning systems without
authorisation may be illegal. This tool identifies itself with an
educational User-Agent and rate-limits its requests by default.

## How it works

For each URL query parameter it runs:

1. **Baseline** — records the normal response.
2. **Error-based probe** — appends a lone quote (`'`); a database error in
   the response (SQLite/MySQL/PostgreSQL/Oracle/MSSQL patterns) indicates
   the input reaches a SQL query unsanitised.
3. **Boolean-based probe** — compares `AND 1=1` (TRUE) vs `AND 1=2`
   (FALSE); if TRUE matches the baseline and FALSE differs, the parameter
   controls query logic.
4. **Auth-bypass probe** (optional `--login-url`) — tries classic payloads
   such as `' OR 1=1 --` against a login form and checks whether login
   succeeds while a wrong-credential baseline fails.

Parameters are probed concurrently (`--threads`), with a shared minimum
delay between requests (`--delay`, default 0.2 s), a per-request timeout,
timestamped logging (optionally to `--log-file`), and an optional JSON
report (`--report`). Exit code is 1 when findings exist, 0 when clean.

Stdlib only — no `pip install` needed (Python 3.8+).

## Usage

```bash
# start the included intentionally-vulnerable LOCAL demo app
python3 tests/demo_app.py 8771

# scan a parameter + the demo login form
python3 sql_injection_scanner.py "http://127.0.0.1:8771/item?id=1" \
    --login-url http://127.0.0.1:8771/login --report report.json

# the parameterised (safe) endpoint — expect no findings
python3 sql_injection_scanner.py "http://127.0.0.1:8771/safe-item?id=1"

python3 sql_injection_scanner.py --help
```

## Sample output (real run against the local demo app)

```
=== SQL Injection Scan Report ===
Target: http://127.0.0.1:8771/item?id=1
[VULNERABLE] error-based via parameter 'id'
  payload : 1'
  evidence: database error matched /sqlite3\.(OperationalError|DatabaseError)/ (HTTP 500)
[VULNERABLE] boolean-based via parameter 'id'
  payload : 1 AND 1=1  vs  1 AND 1=2
  evidence: TRUE response identical to baseline (49 bytes); FALSE response differs (14 bytes)
[VULNERABLE] auth-bypass via parameter 'username'
  payload : ' OR 1=1 --
  evidence: login succeeded with payload (HTTP 200); wrong-credential baseline failed
Total findings: 3
```

The safe endpoint (`/safe-item`, parameterised query) correctly produced
`No SQL injection indicators found.` — no false positive.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests spin up `tests/demo_app.py` (an intentionally vulnerable localhost
app using in-memory SQLite, with vulnerable and safe endpoints) and verify
detection, auth bypass, and no false positive on the safe endpoint.
**Never deploy the demo app — it is deliberately insecure.**

## Defence this teaches

Parameterised queries (prepared statements): send the query structure and
user values separately so input is always data, never SQL code.

Built by Santosh Thakur for the Syntecxhub Cybersecurity Internship (Week 3).
