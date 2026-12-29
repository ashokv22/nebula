# UAT Log Investigator

Read-only FastAPI prototype querying existing Loki logs through an SSH tunnel.

## Run in Ubuntu WSL

Terminal 1:

```bash
ssh -N -L 13100:127.0.0.1:3100 dev
```

Terminal 2:

```bash
cd uat-investigator
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000
```

Try:

```bash
curl -s http://127.0.0.1:8000/health | jq .
curl -s 'http://127.0.0.1:8000/requests/39c1Yjae?minutes=1440' | jq '{request_id,count,start:(.start.message),end:(.end.message),errors:[.errors[].message]}'
curl -s 'http://127.0.0.1:8000/errors/recent?minutes=60&limit=20' | jq '{count,errors:[.errors[]|{timestamp,request_id,exception,message:(.message|split("\n")[0])}]}'
curl -s http://127.0.0.1:8000/analyze -H 'Content-Type: application/json' -d '{"requestId":"Qwk449Um","minutes":1440}' | jq .
curl -s http://127.0.0.1:8000/analyze -H 'Content-Type: application/json' -d '{"text":"ERROR external API failed with status 502"}' | jq .
curl -s 'http://127.0.0.1:8000/leads/LEAD-123/submissions?env=uat&days=7' \
  -H 'X-Request-Investigation-Token: YOUR_TOKEN' | jq .
curl -s 'http://127.0.0.1:8000/leads/LEAD-123/submissions/SUBMISSION_ID?env=uat' \
  -H 'X-Request-Investigation-Token: YOUR_TOKEN' | jq .
curl -sS 'http://127.0.0.1:8000/leads/LEAD-123/submissions/SUBMISSION_ID?env=prod&download=true' \
  -H 'X-Request-Investigation-Token: YOUR_TOKEN' -OJ
```

Docs: http://127.0.0.1:8000/docs

Keep port 8000 bound to localhost unless the service is protected. Set
`REQUEST_INVESTIGATION_TOKEN` to require the `X-Request-Investigation-Token`
header on `/requests/{request_id}`. The detailed response retains request
evidence with common password, token, secret, and authorization values redacted;
large application-log event messages are previews, with full redacted evidence
available in the detailed `timeline` field.

Loki range-query limit applies; a large result can be truncated. The current implementation does not paginate.

Set `API_TOKEN` to enable Groq analysis. The service sends only a compact,
redacted diagnostic context to `openai/gpt-oss-20b`; it does not alter the
existing request timeline or raw-log responses. Context defaults are capped at
40 events, 900 characters per event, and 12,000 total characters. Successful
request-ID analyses are cached by the fingerprint of that compact context;
send `"forceRefresh": true` to bypass the cache.

For `/analyze` request-ID investigations, the optional
`X-Request-Investigation-Token` header follows the same protection as the
request timeline endpoint. `minutes` defaults to 60 and is limited to 1-1440.

Lead submission endpoints query Loki for
`[FeignKeilodofinClient#saveLoan]` entries and verify `partnerLoanId` against
the requested lead ID. The submissions list defaults to a seven-day lookback
(maximum 30 days) and returns metadata only; use the individual submission
endpoint for a payload preview or `download=true` to save the exact JSON.

## Blast Radius

Blast Radius provides deterministic incident summaries from Loki; it does not
use an LLM. It uses the existing Logback parser and request-marker parser also
used by LENS. It does not infer application health from the absence of errors.

```bash
curl -sS 'http://127.0.0.1:8000/blast-radius/api-failures?env=dev&window=15m&sortBy=failures&limit=50' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/api-failures/API_ID?env=dev&window=15m' \
  -H 'X-Request-Investigation-Token: YOUR_TOKEN' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/api-failures/API_ID/logs?env=dev&window=15m&offset=0&limit=50' \
  -H 'X-Request-Investigation-Token: YOUR_TOKEN' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/api-failures/API_ID/users?env=dev&window=15m&offset=0&limit=50' \
  -H 'X-Request-Investigation-Token: YOUR_TOKEN' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/overview?env=uat&window=15m' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/incidents/BR_ID?env=uat&window=15m' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/incidents/BR_ID/logs?env=uat&window=15m&offset=0&limit=50' | jq .
curl -sS 'http://127.0.0.1:8000/blast-radius/incidents/BR_ID/users?env=uat&window=15m&offset=0&limit=50' | jq .
```

API paths:

| Method | Path | Query parameters |
| --- | --- | --- |
| GET | `/blast-radius/api-failures` | `env`, `window`, `status` (optional), `method` (optional), `condition` (optional), `sortBy=failures\|rate\|recent\|trend`, `offset` (default 0), `limit` (default 50, max 200) |
| GET | `/blast-radius/api-failures/{api_id}` | `env`, `window` |
| GET | `/blast-radius/api-failures/{api_id}/logs` | `env`, `window`, `fingerprint` (optional), `status` (optional), `nodeId` (optional), `offset` (default 0), `limit` (default 100, max 200) |
| GET | `/blast-radius/api-failures/{api_id}/users` | `env`, `window`, `offset` (default 0), `limit` (default 100, max 200) |
| GET | `/blast-radius/overview` | `env=dev\|uat\|prod` (default `uat`), `window=15m\|30m\|1h\|6h\|24h` (default `1h`) |
| GET | `/blast-radius/incidents/{incident_id}` | `env`, `window` |
| GET | `/blast-radius/incidents/{incident_id}/logs` | `env`, `window`, `nodeId` (optional), `fingerprint` (optional), `endpoint` (optional), `offset` (default 0), `limit` (default 100, max 200) |
| GET | `/blast-radius/incidents/{incident_id}/users` | `env`, `window`, `offset` (default 0), `limit` (default 100, max 200) |

`env=dev` selects `{env="dev",app="backend"}`; UAT and PROD use the
existing environment selectors. The overview compares two adjacent windows of
the selected size. Trends are failure-volume comparisons, not failure rates:
the observed request markers do not provide a reliable denominator for every
environment.

The API failure watchlist is a separate HTTP-only query path: it filters failed
`REQ END` markers and groups deduplicated requests by normalized endpoint and
method. Application `ERROR` lines are not counted as HTTP failures. Its
successful-request query is limited to endpoints present in the failure
results. A rate is returned only when both populations have complete request
IDs, the queries are uncapped, and both windows have log coverage. Otherwise
`totalRequests` and `failureRate` are `null`. Zero-baseline trends are
`UNKNOWN`; partial responses expose lower-bound group values but null summary
and pagination totals. The watchlist uses the shared query cap and TTL
configuration, with cached analyses keyed by environment and window.
HTTP 5xx failures trigger `DEGRADED` at the configurable
`BLAST_RADIUS_API_DEGRADED_5XX_FAILURES` threshold (default 1); isolated 4xx
authentication failures do not trigger degradation by themselves.

The overview response contains `environment`, `window`, `generatedAt`,
`dataStatus`, `operationalStatus`, `briefing`, `metrics`, `incidents`, and
`warnings`. `dataStatus` is `AVAILABLE`, `NO_DATA`, `PARTIAL`, or `UNAVAILABLE`.
Unavailable metrics are `null`; values in `PARTIAL` responses are lower bounds
and may not represent a complete zero. `operationalStatus` is `DEGRADED` when
current failure evidence is present and otherwise `UNKNOWN`: the logs do not
provide sufficient independent health/coverage evidence to assert
`OPERATIONAL`. A Loki failure returns
`UNAVAILABLE`; no returned logs returns `NO_DATA`; a capped query, missing
window coverage, or unparsed lines returns `PARTIAL`.

API detail reuses the watchlist analysis and fetches additional log context only
for failed request IDs, in batches of at most 100 IDs and 10 batches, under the
same 5,000-entry evidence cap. Its fingerprints are application `ERROR` or
exception evidence and are not counted as failed HTTP requests. Related APIs
are reported only when correlated evidence explicitly shares an upstream
dependency, error fingerprint, request ID, correlation/trace ID, or integration; shared
request IDs and correlation/trace IDs are hashed separately. Shared evidence
is not a causal claim. Graph nodes and edges are capped, with omitted counts
reported. Detail, log, and affected-user routes use the existing
`X-Request-Investigation-Token` check when configured. Log messages are
redacted and normalized, and affected-user IDs are one-way pseudonyms.
`PARTIAL` detail responses mark affected completeness fields and unknown
metrics explicitly rather than treating missing evidence as zero. A missing
API in a partial watchlist is not returned as a definitive 404.

An incident detail response contains the summary, classification and evidence,
fingerprints, endpoint impact, recovery evidence, graph, timeline, correlation
evidence, recommended actions, and warnings. Graph edge endpoints reference
nodes in the same response. Relationship confidence is `CONFIRMED` only for
directly observed co-occurrence; shared upstream/integration evidence between
incidents is `SUSPECTED`. Log responses contain sanitized entries and pagination
metadata. User responses contain counts and one-way pseudonymous user IDs,
never usernames; set `BLAST_RADIUS_USER_HASH_KEY` to keep those IDs stable
across process restarts and replicas.
Each affected-user result includes request IDs for the existing LENS request
timeline (`/requests/{request_id}?env=...`). A direct `/users/{username}/activity`
link is not returned because the username is intentionally not exposed.

Failure queries use LogQL line filters for `ERROR`, exception declarations,
and failed `REQ END` statuses. The engine then fetches context only for request
IDs from those failure lines, in batches of at most 100 IDs (10 batches), and
looks for `REQ END` lines with 1xx-3xx statuses only on endpoints implicated
by failures.
Two one-entry probes check whether each comparison window has any logs. INFO
logs are not retrieved as an initial broad result set. A 5,000-entry global
evidence cap is retained; hitting the cap is reported as partial rather than
silently treated as complete. Exact incident logs can be requested with
pagination.

At 362,000 HTTP requests/day, a 24-hour selection compares up to 48 hours
(about 724,000 requests before counting additional per-request log lines).
The filters reduce returned data, but Loki still needs to scan matching streams;
the largest windows and a high failure volume can therefore be expensive. In
the usual low-failure case the work is one filtered failure query plus two
one-entry coverage probes, with additional bounded context and success queries
when evidence warrants them. Production query cost should be measured against
actual log-line volume and Loki retention/index configuration.

LENS parsing is reused for Logback MDC request IDs/usernames, `REQ START` and
`REQ END` endpoint/status fields, exception declarations, and username
normalization. A request ID is counted once even when several failure/context
lines are present. Without a request ID, separate failure lines remain separate.
An ERROR log and an HTTP failure are kept distinct: final HTTP status and
`failureStatus` are separate fields. Fingerprints normalize dynamic path and
message identifiers and do not depend on status codes, keeping incident IDs
stable as statuses change across overlapping windows. Severity is based on
current impact; lifecycle is based on current/previous failures and matching
success evidence; trend is based on failure-volume comparison.

Recovery is not inferred solely from declining failures. `RESOLVED` requires
successful requests on every known affected endpoint after the latest failure
and expiration of `BLAST_RADIUS_RECOVERY_QUIET_SECONDS` (default 300). Missing
or insufficient evidence remains `UNKNOWN` or `RECOVERING`. Generic `Client`
class names alone do not establish vendor attribution; explicit Feign or
integration/upstream markers are required.

Detailed incident, log, and user routes use the existing
`X-Request-Investigation-Token` check when `REQUEST_INVESTIGATION_TOKEN` is
configured. The overview remains aggregate-only. Log messages pass through
the existing sensitive-value redaction helpers; arbitrary free-form text cannot
be guaranteed free of every possible personal identifier.

Threshold settings can be overridden with `BLAST_RADIUS_HIGH_FAILURES` (10),
`BLAST_RADIUS_CRITICAL_FAILURES` (50), `BLAST_RADIUS_HIGH_USERS` (10), and
`BLAST_RADIUS_CRITICAL_USERS` (50). These initial values are configurable, not
calibrated production SLOs. `BLAST_RADIUS_QUERY_LIMIT` defaults to 5000 and is
clamped to that maximum; `BLAST_RADIUS_CACHE_TTL_SECONDS` defaults to 60.
Identical concurrent analyses share one cached analysis.

API failure conditions retain the 5xx and absolute critical thresholds. 4xx
volume or percentage alone does not degrade an API: when at least five current
4xx requests occur, correlated error context is classified as expected
authentication/input validation or abnormal application/integration evidence.
Degradation for abnormal 4xx evidence requires at least five unique abnormal
requests, at least 20 reliably covered requests, and a 20% abnormal failure
rate. The defaults are configurable with
`BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES`,
`BLAST_RADIUS_API_ABNORMAL_4XX_MIN_SAMPLE_REQUESTS`, and
`BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURE_RATE`. Incomplete or unrecognized
context produces `UNKNOWN`; `conditionEvidenceComplete` exposes coverage.

Complete fixture-based response examples are available in
[blast-radius-api-examples.md](./docs/blast-radius-api-examples.md).
