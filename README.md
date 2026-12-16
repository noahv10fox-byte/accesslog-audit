# accesslog-audit

`accesslog-audit` is an offline Python CLI that triages Apache and Nginx
access logs. It highlights path traversal, injection probes, sensitive paths,
scanner user agents, unusual HTTP methods, and clients with many errors or
authentication failures. Version **0.1.0**.

It reads local files only. It never sends requests, resolves hosts, or
contacts the network.

## Input format

Common and combined access log lines are supported. Combined lines include
referer and user agent fields; common lines stop after the response size.
Empty lines are ignored. Malformed lines are counted. Request paths are URL
decoded twice for matching, so single and double percent-encoding are both
checked.

## Checks

- **high – `path_traversal`:** decoded path contains `../` or `..\`, or the raw
  path contains `%2e%2e`.
- **high – `injection_attempt`:** decoded path or query matches a small set of
  SQL injection, script injection, or command injection patterns.
- **medium – `sensitive_path`:** path targets common sensitive files or admin
  panels such as `/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`,
  `/server-status`, `/actuator`, or `/etc/passwd`.
- **medium – `scanner_user_agent`:** user agent contains a known scanner token
  such as `sqlmap`, `nikto`, `nuclei`, `gobuster`, `ffuf`, or `wpscan`.
- **medium – `suspicious_method`:** method is `TRACE`, `TRACK`, or `CONNECT`.
- **medium – `high_error_client`:** a client gets at least `--max-404` 404
  responses (default 20).
- **medium – `auth_failure_burst`:** a client gets at least
  `--max-auth-failures` 401 or 403 responses (default 10).

Findings for path, injection, scanner, and method rules are grouped per client
and per rule. Each finding includes a count and up to three examples.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
accesslog-audit access.log
accesslog-audit access.log --json
accesslog-audit access.log --max-404 10 --max-auth-failures 5
accesslog-audit access.log --fail-on-findings
python -m accesslog_audit access.log
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--max-404 N` | 404 responses per client for `high_error_client` (default: 20) |
| `--max-auth-failures N` | 401/403 responses per client for `auth_failure_burst` (default: 10) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `access.log` had 7 requests from `203.0.113.5` and 1 malformed line:
a normal request, `/.env`, `/..%2fetc/passwd`, a SQL injection probe,
a `sqlmap` request, a `TRACE` request, and a 404.

Command:

```bash
accesslog-audit access.log
```

Real output:

```text
Scanned 1 file(s): 7 request(s), 1 malformed line(s), 1 client(s), 1 flagged.
Findings (5):
  [HIGH] 203.0.113.5 injection_attempt: request paths contain SQL, script, or command injection markers examples=/login?q=1%27%20OR%201%3D1
  [HIGH] 203.0.113.5 path_traversal: request paths contain directory traversal sequences examples=/..%2fetc/passwd
  [MEDIUM] 203.0.113.5 scanner_user_agent: user agent matches a known scanner or attack tool examples=sqlmap/1.7
  [MEDIUM] 203.0.113.5 sensitive_path: request paths target common sensitive files or admin panels examples=/.env, /..%2fetc/passwd
  [MEDIUM] 203.0.113.5 suspicious_method: unusual HTTP method observed examples=TRACE /admin
Clients:
  203.0.113.5: requests=7 4xx=1 5xx=0 404=1 auth_failures=0 flagged=yes
```

With `--json`, the report contains `summary`, `thresholds`, `findings`,
`clients`, and `errors`. Each finding has `client`, `rule`, `severity`,
`count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=accesslog_audit --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- Patterns are heuristic and can flag legitimate requests. Security scanners
  and penetration tests authorized by the site owner produce the same signs
  as hostile probes. Review findings before blocking a client.
- Only common and combined access log formats are parsed. JSON logs, W3C
  extended logs, load balancer logs, and container runtime formats are not
  supported.
- Client identity is the logged remote address. Behind a proxy or CDN, this is
  the proxy address unless the log format includes the real client elsewhere.
- User-agent strings can be spoofed and often are. A missing scanner token does
  not mean the client is benign.
- Injection patterns cover common SQL, script, and command markers only. They
  do not decode every encoding, parse headers, inspect request bodies, or
  confirm that an attack succeeded.
- Status-code thresholds count the whole input file. There is no time window,
  sliding rate, or baseline per endpoint.
- Findings are grouped per client and rule. Distinct evidence beyond the first
  three examples is counted but not displayed.
- Paths with query strings are matched as one string. The tool does not split
  or score individual query parameters.
