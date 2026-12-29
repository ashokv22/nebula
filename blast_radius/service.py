import asyncio
import hashlib
import hmac
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from fastapi import HTTPException

from core.config import (
    BLAST_RADIUS_CACHE_TTL_SECONDS,
    BLAST_RADIUS_CRITICAL_FAILURES,
    BLAST_RADIUS_CRITICAL_USERS,
    BLAST_RADIUS_HIGH_FAILURES,
    BLAST_RADIUS_HIGH_USERS,
    BLAST_RADIUS_QUERY_LIMIT,
    BLAST_RADIUS_RECOVERY_QUIET_SECONDS,
    BLAST_RADIUS_USER_HASH_KEY,
    selector_for_blast_radius_environment,
)
from core.security import redact_analysis_text
from lens.loki import loki_query
from lens.parser import parse_request_fields
from lens.service import classify_error, is_anonymous_username, normalize_username

WINDOW_SECONDS = {
    "15m": 15 * 60,
    "30m": 30 * 60,
    "1h": 60 * 60,
    "6h": 6 * 60 * 60,
    "24h": 24 * 60 * 60,
}
MAX_RELATED_INCIDENTS = 20
REQUEST_ID_BATCH_SIZE = 100
MAX_REQUEST_ID_BATCHES = 10
MAX_ENDPOINT_PATTERNS = 100
MAX_ENDPOINT_PATTERN_LENGTH = 8000
UUID_PATTERN = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
DYNAMIC_PATH_SEGMENT = re.compile(
    r"(?i)^(?:\d{4,}|[0-9a-f]{8}-[0-9a-f-]{27,}|[a-z0-9_-]{24,})$"
)
SENSITIVE_PATH_SEGMENT = re.compile(
    r"(?i)^(?:[^/@\s]+@[^/@\s]+|[A-Z]{5}\d{4}[A-Z])$"
)
RESOURCE_PATH_SEGMENTS = {
    "account", "accounts", "app", "application", "applications", "customer",
    "customers", "lead", "leads", "loan", "loans", "party", "parties",
    "relatedparty", "related-party", "related_party", "submission",
    "submissions", "user", "users",
}
STATIC_RESOURCE_SEGMENTS = {
    "active", "all", "count", "current", "initiate", "lookup", "me",
    "search", "self", "stats", "status", "submit", "summary", "validate",
    "verify",
}
PATH_FIELD_PATTERN = re.compile(r"(?i)\b(uri|path|url)=([^|\s]+)")
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?\b"
)
REQUEST_ID_PATTERN = re.compile(r"(?i)\b(?:request|correlation)[_-]?id\s*[:=]\s*[\w-]+")
IDENTIFIER_FIELD_PATTERN = re.compile(
    r"(?i)\b(?:application|app|lead|customer|user)[_-]?id\s*[:=]\s*[\w-]+"
)
DYNAMIC_IDENTIFIER_FIELD_PATTERN = re.compile(
    r"(?i)(?P<key>\b(?:user(?:name|[ _-]?id)?|lead(?:[ _-]?id)?|"
    r"application(?:[ _-]?id)?|app[ _-]?id|applicant[ _-]?id|"
    r"related[ _-]?party(?:[ _-]?id)?|party[ _-]?id|customer[ _-]?id|"
    r"request[ _-]?id|correlation[ _-]?id|trace[ _-]?id|span[ _-]?id|"
    r"loan[ _-]?id|submission[ _-]?id|account[ _-]?id|tenant[ _-]?id|"
    r"transaction[ _-]?id|external[ _-]?id|beneficiary[ _-]?id|"
    r"borrower[ _-]?id|case[ _-]?id|workflow[ _-]?id|process[ _-]?id|"
    r"session[ _-]?id|event[ _-]?id)\s*[:=]\s*)"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;&}|)\]]+)"
)
USER_PHRASE_PATTERN = re.compile(
    r"(?i)(\b(?:user|username)\s+)(?:['\"])?"
    r"[A-Za-z0-9][A-Za-z0-9._@+-]{1,}(?:['\"])?"
    r"(?=\s+(?:got|has|had|was|is|received|created|submitted|initiated|"
    r"failed|not|could|cannot|caused|triggered|raised|threw)\b)"
)
LABELED_IDENTIFIER_PHRASE_PATTERN = re.compile(
    r"(?i)(\b(?:lead|application|related[ _-]?party|party|customer|user|"
    r"loan|submission|request|correlation|trace)\s+(?:id\s+)?)"
    r"[A-Za-z0-9][A-Za-z0-9._@+-]{2,}"
    r"(?=\s+(?:got|has|had|was|is|received|created|submitted|initiated|"
    r"failed|not|could|cannot|caused|triggered|raised|threw)\b)"
)
USER_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)(\b(?:user|username)\s+(?:is|was|=|:)\s*)"
    r"(?:['\"])?[A-Za-z0-9][A-Za-z0-9._@+-]{1,}(?:['\"])?"
)
EMBEDDED_URL_PATTERN = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
ROOT_CAUSE_PATTERN = re.compile(
    r"(?im)^\s*Caused by:\s*(?P<exception>[\w.$]+(?:Exception|Error))"
)
UPSTREAM_PATTERN = re.compile(
    r"(?i)\b(?:upstream|vendor|integration)\s*[:=]\s*([a-z0-9][a-z0-9._-]{1,80})"
)
FEIGN_CLIENT_PATTERN = re.compile(r"\bFeign([A-Z][A-Za-z0-9]{2,})Client(?:#|\b)")
STATUS_PATTERN = re.compile(r"(?i)\b(?:http\s*)?(?:status|statuscode)\s*[:=]?\s*(\d{3})\b")
HTTP_STATUS_PATTERN = re.compile(r"(?i)\bHTTP\s+([1-5]\d{2})\b")
URL_PATTERN = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)

_analysis_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_analysis_locks: dict[tuple[str, str], asyncio.Lock] = {}


def normalize_endpoint(uri: str | None) -> str | None:
    if not uri:
        return None
    path = urlsplit(uri).path or uri.split("?", 1)[0]
    segments = path.split("/")
    normalized = []
    for index, segment in enumerate(segments):
        previous = segments[index - 1].casefold() if index else ""
        is_identifier = (
            DYNAMIC_PATH_SEGMENT.fullmatch(segment)
            or SENSITIVE_PATH_SEGMENT.fullmatch(segment)
            or (
                previous in RESOURCE_PATH_SEGMENTS
                and segment.casefold() not in STATIC_RESOURCE_SEGMENTS
            )
        )
        normalized.append(":id" if is_identifier else segment)
    return "/".join(normalized)


def _normalized_embedded_url(match: re.Match) -> str:
    value = match.group(0)
    trailing = value[len(value.rstrip(".,;:!?)]")):]
    value = value[:-len(trailing)] if trailing else value
    parsed = urlsplit(value)
    authority = parsed.netloc.rsplit("@", 1)[-1]
    path = normalize_endpoint(parsed.path) or "/"
    normalized = f"{parsed.scheme}://{authority}{path}" if authority else path
    return normalized + trailing


def _exception_types(message: str, exception: str | None = None) -> list[str]:
    result = []
    if exception:
        result.append(exception)
    result.extend(
        match.group("exception")
        for match in ROOT_CAUSE_PATTERN.finditer(message)
    )
    return list(dict.fromkeys(result))


def _redact_runtime_identifiers(message: str) -> str:
    message = redact_analysis_text(message)
    message = DYNAMIC_IDENTIFIER_FIELD_PATTERN.sub(
        lambda match: match.group("key") + "<id>", message
    )
    message = USER_PHRASE_PATTERN.sub(r"\1<user>", message)
    message = USER_ASSIGNMENT_PATTERN.sub(r"\1<user>", message)
    message = LABELED_IDENTIFIER_PHRASE_PATTERN.sub(r"\1<id>", message)
    return message


def _normalized_error_text(message: str, request_id: str | None) -> str:
    lines = message.splitlines()
    selected_lines = lines[:1] + [
        line for line in lines[1:] if ROOT_CAUSE_PATTERN.match(line)
    ]
    message = " ".join(selected_lines)[:1000]
    message = UUID_PATTERN.sub("<uuid>", message)
    message = TIMESTAMP_PATTERN.sub("<timestamp>", message)
    message = _redact_runtime_identifiers(message)
    if request_id:
        message = re.sub(
            rf"(?<![A-Za-z0-9]){re.escape(request_id)}(?![A-Za-z0-9])",
            "<request>",
            message,
            flags=re.IGNORECASE,
        )
    message = UUID_PATTERN.sub("<uuid>", message)
    message = TIMESTAMP_PATTERN.sub("<timestamp>", message)
    message = REQUEST_ID_PATTERN.sub("requestId=<request>", message)
    message = IDENTIFIER_FIELD_PATTERN.sub("identifier=<id>", message)
    message = EMBEDDED_URL_PATTERN.sub(_normalized_embedded_url, message)
    message = re.sub(r"\s+", " ", message).strip().casefold()
    return message


def _safe_user_id(user: str | None) -> str | None:
    if not user or user.strip().casefold() in {
        "anonymous", "anonymoususer", "anonymous_user", "anonymous-user", "unknown", "n/a"
    }:
        return None
    normalized = user.strip().casefold()
    if normalized.endswith("@dcbindia.com"):
        normalized = normalized[:-len("@dcbindia.com")]
    digest = hmac.new(
        BLAST_RADIUS_USER_HASH_KEY.encode("utf-8"),
        normalized.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return "user-" + digest[:12]


def _safe_message(message: str) -> str:
    safe = URL_PATTERN.sub("[URL]", _redact_runtime_identifiers(message))
    safe = IDENTIFIER_FIELD_PATTERN.sub("identifier=[REDACTED]", safe)
    safe = PATH_FIELD_PATTERN.sub(
        lambda match: f"{match.group(1)}={normalize_endpoint(match.group(2)) or '[REDACTED]'}",
        safe,
    )
    return re.sub(r"(?i)([?&][^=&#\s]+=)[^&#\s]+", r"\1[REDACTED]", safe)


def _camel_label(value: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)
    value = re.sub(r"[^A-Za-z0-9._ -]", "", value)
    return value.strip()[:80] or "Unknown integration"


def _integration_for(entries: list[dict]) -> str | None:
    text = " ".join(
        f"{entry.get('logger') or ''} {entry.get('message') or ''}" for entry in entries
    )
    match = FEIGN_CLIENT_PATTERN.search(text)
    if match:
        return _camel_label(match.group(1))
    match = re.search(
        r"(?i)\b(?:integration|vendor)\s*[:=]\s*([A-Za-z][A-Za-z0-9._-]{1,50})\b",
        text,
    )
    return _camel_label(_safe_message(match.group(1))) if match else None


def _service_name_for(entries: list[dict]) -> str | None:
    for entry in entries:
        labels = entry.get("labels") or {}
        service_name = labels.get("service_name") or labels.get("app")
        if service_name:
            return _camel_label(_safe_message(service_name))
    return None


def _upstream_for(entries: list[dict]) -> str | None:
    text = " ".join(entry.get("message") or "" for entry in entries)
    match = UPSTREAM_PATTERN.search(text)
    if match:
        return _camel_label(_safe_message(match.group(1)))
    return None


def _failure_status(entries: list[dict]) -> int | None:
    statuses = []
    for entry in entries:
        for marker in ("END", "START"):
            fields = parse_request_fields(entry, marker)
            if fields and fields.get("status") is not None:
                statuses.append(fields["status"])
        message = entry.get("message") or ""
        for pattern in (STATUS_PATTERN, HTTP_STATUS_PATTERN):
            match = pattern.search(message)
            if match:
                statuses.append(int(match.group(1)))
    failing_statuses = [status for status in statuses if status >= 400]
    return failing_statuses[-1] if failing_statuses else (statuses[-1] if statuses else None)


def _category(entries: list[dict], endpoint: str | None, integration: str | None,
              upstream: str | None) -> tuple[str, list[str]]:
    text = " ".join(
        f"{entry.get('logger') or ''} {entry.get('exception') or ''} "
        f"{entry.get('message') or ''}" for entry in entries
    ).casefold()
    evidence = []
    if any(classify_error(entry, endpoint) == "authentication" for entry in entries):
        evidence.append("Authentication-related logger, exception, message, or endpoint observed")
        return "AUTHENTICATION", evidence
    if re.search(r"sql|database|jdbc|hibernate|datasource|sqlstate", text):
        evidence.append("Database-related exception or logger evidence observed")
        return "DATABASE", evidence
    if re.search(r"socket|connectexception|unknownhost|sockettimeout|timed? ?out|connection reset", text):
        evidence.append("Network or connection error signature observed")
        return "NETWORK", evidence
    if integration or upstream:
        evidence.append("Explicit client, integration, or upstream identifier observed")
        return "VENDOR", evidence
    if any(entry.get("exception") or entry.get("level") == "ERROR" for entry in entries):
        evidence.append("Application error or exception observed without a confirmed upstream")
        return "APPLICATION", evidence
    return "UNKNOWN", ["Logs establish a failure but do not identify its origin"]


def _failure_query(selector: str) -> str:
    pattern = (
        r"(?i)\bERROR\b|(?:Exception|Error):|REQ END\s*\|.*"
        r"\b(?:status(?:code)?|httpstatus)\s*=\s*[45]\d{2}\b"
    )
    return selector + " |~ " + json.dumps(pattern)


def _request_context_query(selector: str, request_ids: list[str]) -> str:
    pattern = r"\[(" + "|".join(re.escape(request_id) for request_id in request_ids) + r"),"
    return selector + " |~ " + json.dumps(pattern)


def _endpoint_pattern(endpoint: str) -> str:
    normalized = normalize_endpoint(endpoint) or endpoint
    segments = normalized.split("/")
    path_pattern = "/".join(
        r"[^/|? ]+" if segment == ":id" else re.escape(segment)
        for segment in segments
    )
    return r"(?:uri|path|url)=" + path_pattern + r"(?:/|[|? ]|$)"


def _endpoint_query_pattern(endpoints: list[str]) -> str:
    return r"(?i)(?:" + "|".join(_endpoint_pattern(endpoint) for endpoint in endpoints) + r")"


def _success_endpoint_query(selector: str, endpoints: list[str]) -> str:
    return (
        selector + ' |= "REQ END" |~ '
        + json.dumps(_endpoint_query_pattern(endpoints))
        + " |~ " + json.dumps(r"(?i)\b(?:status(?:code)?|httpstatus)\s*=\s*[1-3]\d{2}\b")
    )


def _entry_key(entry: dict) -> tuple:
    labels = entry.get("labels") or {}
    return (
        entry.get("timestamp"),
        entry.get("raw") or entry.get("message"),
        tuple(sorted(labels.items())),
    )


def _merge_entries(entries: list[dict], additions: list[dict], result_limit: int,
                   query_limit: int) -> tuple[bool, bool]:
    known = {_entry_key(entry) for entry in entries}
    truncated = False
    for entry in additions:
        key = _entry_key(entry)
        if key in known:
            continue
        if len(entries) >= result_limit:
            truncated = True
            break
        entries.append(entry)
        known.add(key)
    return truncated, len(additions) >= query_limit


def _batches(values: list[str], size: int) -> list[list[str]]:
    return [values[index:index + size] for index in range(0, len(values), size)]


async def _query_window(query: str, start: datetime, end: datetime, limit: int) -> list[dict]:
    minutes = max(1, int((end - start).total_seconds() // 60))
    return await loki_query(
        query,
        minutes,
        limit,
        window_start=start,
        window_end=end,
        include_labels=True,
    )


def _fingerprint(entries: list[dict], exception: str | None,
                 category: str, integration: str | None, upstream: str | None,
                 request_id: str | None, endpoint: str | None) -> str:
    message = next(
        (
            entry.get("message") or ""
            for entry in entries
            if entry.get("level") == "ERROR" or entry.get("exception")
        ),
        "",
    )
    normalized_message = _normalized_error_text(message, request_id)
    without_status = re.sub(r"(?i)\bhttp\s+[45]\d{2}\b", " ", normalized_message)
    without_status = re.sub(
        r"(?i)\bstatus(?:code)?\s*[:=]?\s*[45]\d{2}\b", " ", without_status
    )
    without_status = re.sub(r"\s+", " ", without_status).strip()
    generic_messages = {
        "", "error", "failed", "request failed", "internal server error",
        "an error occurred", "unknown error",
    }
    exception_types = _exception_types(message, exception)
    material = {
        "exceptionTypes": exception_types,
        "category": category,
        "integration": integration.casefold() if integration else None,
        "upstream": upstream.casefold() if upstream else None,
        "message": without_status,
        "endpointFallback": (
            endpoint if not exception_types and without_status in generic_messages else None
        ),
    }
    return "FP-" + hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16].upper()


def _signature_label(status: int | None, exception: str | None, message: str) -> str:
    parts = []
    if status and status >= 400:
        parts.append(f"HTTP {status}")
    if exception:
        parts.append(exception.rsplit(".", 1)[-1])
    if not parts:
        cleaned = _safe_message(message.partition("\n")[0] if message else "Observed failure")
        parts.append(URL_PATTERN.sub("[URL]", cleaned)[:140])
    return " — ".join(parts)


def _request_records(entries: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    indexes_by_identity: dict[int, list[int]] = defaultdict(list)
    for index, entry in enumerate(entries):
        indexes_by_identity[id(entry)].append(index)
        status = _failure_status([entry])
        failed_line = (
            entry.get("level") == "ERROR"
            or bool(entry.get("exception"))
            or (status is not None and status >= 400)
        )
        request_id = entry.get("request_id")
        if request_id:
            groups["request:" + request_id].append(entry)
        elif failed_line:
            groups[f"entry:{index}:{entry.get('timestamp')}"].append(entry)

    records = []
    for key, grouped in groups.items():
        grouped.sort(key=lambda entry: entry.get("timestamp") or "")
        observed_status = _failure_status(grouped)
        failures = [
            entry for entry in grouped
            if entry.get("level") == "ERROR" or entry.get("exception")
            or (_failure_status([entry]) or 0) >= 400
        ]
        failed = bool(failures) or (observed_status is not None and observed_status >= 400)
        start_fields = [
            parse_request_fields(entry, "START") for entry in grouped
            if parse_request_fields(entry, "START") is not None
        ]
        end_fields = [
            parse_request_fields(entry, "END") for entry in grouped
            if parse_request_fields(entry, "END") is not None
        ]
        start = start_fields[0] if start_fields else {}
        end = end_fields[-1] if end_fields else {}
        fields = {
            "method": start.get("method") or end.get("method"),
            "uri": start.get("uri") or end.get("uri"),
            "status": end.get("status") if end.get("status") is not None else start.get("status"),
        }
        final_status = fields["status"] if fields["status"] is not None else observed_status
        failure_status = (
            observed_status if observed_status is not None and observed_status >= 400 else None
        )
        if final_status is not None and final_status >= 400:
            failure_status = final_status
        candidate_entries = failures or grouped
        exception_entry = next(
            (entry for entry in candidate_entries if entry.get("exception")), None
        )
        representative = exception_entry or next(
            (entry for entry in candidate_entries if entry.get("level") == "ERROR"),
            candidate_entries[-1],
        )
        endpoint = normalize_endpoint(fields.get("uri"))
        method = fields.get("method")
        integration = _integration_for(grouped)
        service_name = _service_name_for(grouped)
        upstream = _upstream_for(grouped)
        category, classification_evidence = _category(
            grouped, endpoint, integration, upstream
        )
        exception = (
            exception_entry.get("exception") if exception_entry else None
        )
        timestamp = representative.get("timestamp") or grouped[-1].get("timestamp")
        request_id = grouped[0].get("request_id") or None
        usernames = {
            normalize_username(entry["user"])
            for entry in grouped
            if entry.get("user") and not is_anonymous_username(entry["user"])
        }
        user = next(iter(usernames)) if len(usernames) == 1 else None
        message = representative.get("message") or ""
        records.append({
            "key": key,
            "requestId": request_id,
            "userId": _safe_user_id(user),
            "environment": next(
                ((entry.get("labels") or {}).get("env") for entry in grouped
                 if (entry.get("labels") or {}).get("env")),
                None,
            ),
            "status": final_status,
            "failureStatus": failure_status,
            "method": method,
            "endpoint": endpoint,
            "integration": integration,
            "serviceName": service_name,
            "upstream": upstream,
            "category": category,
            "classificationEvidence": classification_evidence,
            "exception": exception,
            "message": _safe_message(message.splitlines()[0])[:300],
            "timestamp": timestamp,
            "failed": failed,
            "fingerprint": (
                _fingerprint(
                    candidate_entries, exception, category,
                    integration, upstream, request_id, endpoint,
                )
                if failed else None
            ),
            "signature": (
                _signature_label(failure_status, exception, message) if failed else None
            ),
            "entryIndexes": [
                index for entry in grouped for index in indexes_by_identity[id(entry)]
            ],
        })
    return records


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _trend(current: int, previous: int, seconds: int) -> dict:
    if current > previous:
        direction = "EXPANDING"
    elif current < previous:
        direction = "CONTRACTING"
    else:
        direction = "STABLE"
    change = round((current - previous) / previous * 100, 1) if previous else None
    return {
        "direction": direction,
        "changePercent": change,
        "comparisonWindowSeconds": seconds,
        "metric": "FAILURE_VOLUME",
    }


def _severity(current: int, total_users: int, affected_apis: int = 0) -> str:
    if current >= BLAST_RADIUS_CRITICAL_FAILURES or total_users >= BLAST_RADIUS_CRITICAL_USERS:
        return "CRITICAL"
    if current >= BLAST_RADIUS_HIGH_FAILURES or total_users >= BLAST_RADIUS_HIGH_USERS:
        return "HIGH"
    if current > 1 or affected_apis > 1:
        return "MODERATE"
    return "LOW"


def _sparkline(records: list[dict], window_start: datetime, window_end: datetime) -> list[dict]:
    buckets = [0] * 6
    span = max((window_end - window_start).total_seconds(), 1)
    for record in records:
        try:
            timestamp = _parse_timestamp(record["timestamp"])
        except (TypeError, ValueError):
            continue
        index = min(5, max(0, int((timestamp - window_start).total_seconds() / span * 6)))
        buckets[index] += 1
    step = (window_end - window_start) / 6
    return [
        {"timestamp": (window_start + step * index).isoformat(), "count": count}
        for index, count in enumerate(buckets)
    ]


def _incident_id(fingerprint: str) -> str:
    return "BR-" + hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:12].upper()


def _build_incidents(records: list[dict], raw_entries: list[dict],
                     window_start: datetime, window_end: datetime,
                     comparison_start: datetime, comparison_end: datetime,
                     allow_resolved: bool = True) -> list[dict]:
    failures = [record for record in records if record["failed"]]
    grouped: dict[str, list[dict]] = defaultdict(list)
    for record in failures:
        grouped[record["fingerprint"]].append(record)
    successes = [
        record for record in records
        if not record["failed"] and record["status"] is not None
        and record["status"] < 400
    ]
    successes_by_endpoint: dict[str, list[dict]] = defaultdict(list)
    for record in successes:
        if record["endpoint"]:
            successes_by_endpoint[record["endpoint"]].append(record)
    incidents = []
    for fingerprint, cluster in grouped.items():
        current = [
            record for record in cluster
            if window_start <= _parse_timestamp(record["timestamp"]) <= window_end
        ]
        previous = [
            record for record in cluster
            if comparison_start <= _parse_timestamp(record["timestamp"]) < comparison_end
        ]
        by_endpoint = Counter(record["endpoint"] for record in current if record["endpoint"])
        previous_by_endpoint = Counter(
            record["endpoint"] for record in previous if record["endpoint"]
        )
        users = {record["userId"] for record in current if record["userId"]}
        all_endpoints = {record["endpoint"] for record in cluster if record["endpoint"]}
        window_endpoints = (
            {record["endpoint"] for record in current if record["endpoint"]}
            or {record["endpoint"] for record in previous if record["endpoint"]}
        )
        integration = next((r["integration"] for r in cluster if r["integration"]), None)
        category = cluster[0]["category"]
        direction = _trend(len(current), len(previous), int((window_end - window_start).total_seconds()))
        latest_failure_by_endpoint = {}
        for record in cluster:
            if record["endpoint"]:
                latest_failure_by_endpoint[record["endpoint"]] = max(
                    latest_failure_by_endpoint.get(record["endpoint"], datetime.min.replace(tzinfo=timezone.utc)),
                    _parse_timestamp(record["timestamp"]),
                )
        latest_failure = max(_parse_timestamp(record["timestamp"]) for record in cluster)
        current_successes = [
            record
            for endpoint in all_endpoints
            for record in successes_by_endpoint.get(endpoint, [])
            if record["timestamp"]
            and window_start <= _parse_timestamp(record["timestamp"]) <= window_end
            and _parse_timestamp(record["timestamp"]) > latest_failure_by_endpoint[endpoint]
        ]
        if current:
            status = "DETECTED" if not previous else "ACTIVE"
            if len(current) < len(previous) and current_successes:
                status = "RECOVERING"
        elif previous:
            covered_endpoints = {
                record["endpoint"] for record in current_successes if record["endpoint"]
            }
            quiet_seconds = (
                window_end - latest_failure
            ).total_seconds()
            if (
                allow_resolved and all_endpoints
                and all_endpoints.issubset(covered_endpoints)
                and quiet_seconds >= BLAST_RADIUS_RECOVERY_QUIET_SECONDS
            ):
                status = "RESOLVED"
            elif current_successes:
                status = "RECOVERING"
            else:
                status = "UNKNOWN"
        else:
            status = "UNKNOWN"
        primary = max(
            cluster,
            key=lambda record: (bool(record["exception"]), bool(record["status"]), record["timestamp"]),
        )
        first_seen = min(cluster, key=lambda record: _parse_timestamp(record["timestamp"]))["timestamp"]
        last_seen = max(cluster, key=lambda record: _parse_timestamp(record["timestamp"]))["timestamp"]
        duration = max(
            0, int((_parse_timestamp(last_seen) - _parse_timestamp(first_seen)).total_seconds())
        )
        public_users = len(users) if users else None
        severity = _severity(
            len(current), len(users), len(by_endpoint),
        )
        incident_events = [
            {
                "timestamp": record["timestamp"],
                "requestId": record["requestId"],
                "userId": record["userId"],
                "endpoint": record["endpoint"],
                "method": record["method"],
                "status": record["status"],
                "failureStatus": record["failureStatus"],
                "message": record["message"],
                "exception": record["exception"],
                "fingerprint": fingerprint,
                "failed": record["failed"],
                "window": "CURRENT" if record in current else "PREVIOUS",
            }
            for record in cluster
        ]
        incident = {
            "incidentId": _incident_id(fingerprint),
            "integration": integration,
            "serviceName": next((r["serviceName"] for r in cluster if r["serviceName"]), None),
            "category": category,
            "severity": severity,
            "status": status,
            "dominantError": primary["signature"],
            "firstSeen": first_seen,
            "lastSeen": last_seen,
            "durationSeconds": duration,
            "failedRequests": len(current),
            "affectedApis": len(window_endpoints) if window_endpoints else None,
            "affectedUsers": public_users,
            "trend": direction,
            "sparkline": _sparkline(current, window_start, window_end),
            "fingerprint": fingerprint,
            "endpoints": sorted(window_endpoints),
            "users": sorted(users),
            "events": incident_events,
            "rawEntries": [
                raw_entries[index]
                for record in cluster for index in record["entryIndexes"]
                if index < len(raw_entries)
            ],
            "classificationEvidence": cluster[0]["classificationEvidence"],
            "upstream": next((r["upstream"] for r in cluster if r["upstream"]), None),
            "successes": current_successes,
            "endpointFailureCounts": dict(by_endpoint or previous_by_endpoint),
        }
        incidents.append(incident)
    by_integration: dict[str, list[dict]] = defaultdict(list)
    by_upstream: dict[str, list[dict]] = defaultdict(list)
    for incident in incidents:
        if incident["integration"]:
            by_integration[incident["integration"]].append(incident)
        if incident["upstream"]:
            by_upstream[incident["upstream"]].append(incident)
    for incident in incidents:
        related = []
        candidates = []
        seen_ids = set()
        for bucket in (
            by_integration.get(incident["integration"], []),
            by_upstream.get(incident["upstream"], []),
        ):
            for other in bucket:
                if other is incident or other["incidentId"] in seen_ids:
                    continue
                candidates.append(other)
                seen_ids.add(other["incidentId"])
                if len(candidates) > MAX_RELATED_INCIDENTS:
                    break
            if len(candidates) > MAX_RELATED_INCIDENTS:
                break
        related_truncated = len(candidates) > MAX_RELATED_INCIDENTS
        for other in candidates[:MAX_RELATED_INCIDENTS]:
            shared = []
            if incident["integration"] and incident["integration"] == other["integration"]:
                shared.append(f"Both failures name integration {incident['integration']}.")
            if incident["upstream"] and incident["upstream"] == other["upstream"]:
                shared.append(f"Both failures name upstream {incident['upstream']}.")
            if shared:
                related.append({
                    "incidentId": other["incidentId"],
                    "relationship": "SHARED_DEPENDENCY",
                    "confidence": "SUSPECTED",
                    "explanation": " ".join(shared) + " Shared dependency does not establish a common cause.",
                })
        incident["relatedIncidents"] = related
        incident["relatedIncidentsTruncated"] = related_truncated
    priority = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "LOW": 1}
    trend_priority = {"EXPANDING": 3, "STABLE": 2, "CONTRACTING": 1, "UNKNOWN": 0}
    incidents.sort(
        key=lambda incident: (
            priority[incident["severity"]],
            trend_priority[incident["trend"]["direction"]],
            incident["durationSeconds"],
            incident["affectedUsers"] or 0,
            incident["failedRequests"],
        ),
        reverse=True,
    )
    return incidents


def _recommended_action(incident: dict) -> str:
    actions = {
        "VENDOR": "Inspect the identified integration or upstream response and its request evidence.",
        "APPLICATION": "Inspect the exception and the affected application endpoint.",
        "AUTHENTICATION": "Check the authentication flow, token validation, and affected endpoint.",
        "NETWORK": "Check connectivity and timeout evidence for the affected dependency.",
        "DATABASE": "Inspect database connectivity and the reported database error signature.",
        "UNKNOWN": "Inspect the supporting log evidence; the available logs do not establish an origin.",
    }
    return actions[incident["category"]]


def _briefing(incidents: list[dict], data_status: str, has_logs: bool) -> dict:
    if data_status == "NO_DATA":
        return {
            "summary": "No log data was returned for the selected comparison windows.",
            "primaryConcern": None,
            "assessment": "Operational health and incident impact are unknown.",
            "recommendedAction": "Check Loki ingestion and the selected environment.",
        }
    if not has_logs or data_status == "UNAVAILABLE":
        return {
            "summary": "Operational status is unknown because usable log evidence is unavailable.",
            "primaryConcern": None,
            "assessment": "No operational conclusion can be drawn from the available data.",
            "recommendedAction": "Check Loki availability and log ingestion before assessing application health.",
        }
    if not incidents:
        if data_status == "PARTIAL":
            return {
                "summary": "No failure clusters were detected in partial results; incident absence is unconfirmed.",
                "primaryConcern": None,
                "assessment": "Loki evidence is incomplete, so no incident conclusion can be drawn.",
                "recommendedAction": "Review the data completeness warning and query limits.",
            }
        return {
            "summary": "No failures were observed in the analyzed logs; this is not proof of application health.",
            "primaryConcern": None,
            "assessment": "No failure clusters were detected in the available observation window.",
            "recommendedAction": "Confirm log coverage and review application health checks.",
        }
    primary = incidents[0]
    count = len(incidents)
    primary_name = primary["integration"] or primary["dominantError"]
    trend_words = {
        "EXPANDING": "expanding",
        "STABLE": "stable",
        "CONTRACTING": "contracting",
        "UNKNOWN": "unknown",
    }
    summary = (
        f"{count} incident{'s' if count != 1 else ''} detected. "
        f"{primary_name} impact is {trend_words[primary['trend']['direction']]}."
    )
    if data_status == "PARTIAL":
        summary += " The analysis is partial; counts may be lower bounds."
    return {
        "summary": summary,
        "primaryConcern": primary_name,
        "assessment": (
            f"{primary['severity']} {primary['category'].lower()} incident; "
            "classification is based on observed log evidence."
        ),
        "recommendedAction": _recommended_action(primary),
    }


def _make_overview(environment: str, window: str, generated_at: datetime,
                   data_status: str, warnings: list[str], incidents: list[dict],
                   has_logs: bool) -> dict:
    visible = [
        {key: value for key, value in incident.items()
         if key in {
             "incidentId", "integration", "serviceName", "category", "severity", "status",
             "dominantError", "firstSeen", "lastSeen", "durationSeconds",
             "failedRequests", "affectedApis", "affectedUsers", "trend", "sparkline",
         }}
        for incident in incidents
    ]
    current_incidents = [incident for incident in incidents if incident["failedRequests"] > 0]
    users = set(user for incident in current_incidents for user in incident["users"])
    endpoints = set(endpoint for incident in current_incidents for endpoint in incident["endpoints"])
    metrics_known = has_logs and data_status in {"AVAILABLE", "PARTIAL"}
    current_impact = any(incident["failedRequests"] > 0 for incident in incidents)
    recovery_in_progress = any(incident["status"] == "RECOVERING" for incident in incidents)
    return {
        "environment": environment,
        "window": window,
        "generatedAt": generated_at.isoformat(),
        "dataStatus": data_status,
        "operationalStatus": (
            "UNKNOWN" if not metrics_known
            else "DEGRADED" if current_impact or recovery_in_progress
            else "UNKNOWN"
        ),
        "briefing": _briefing(incidents, data_status, has_logs),
        "metrics": {
            "activeIncidents": len(current_incidents) if metrics_known else None,
            "affectedApis": (
                len(endpoints) if endpoints else 0 if metrics_known and not current_incidents else None
            ),
            "affectedUsers": (
                len(users) if users else 0 if metrics_known and not current_incidents else None
            ),
            "expandingIncidents": sum(
                incident["trend"]["direction"] == "EXPANDING" for incident in current_incidents
            ) if metrics_known else None,
            "recoveringIncidents": sum(
                incident["status"] == "RECOVERING" for incident in incidents
            ) if metrics_known else None,
        },
        "incidents": visible,
        "warnings": warnings,
    }


def unavailable_analysis(environment: str, window: str, error: str) -> dict:
    generated_at = datetime.now(timezone.utc)
    warning = "Loki query failed; incident metrics and application health are unknown."
    return {
        "overview": _make_overview(
            environment, window, generated_at, "UNAVAILABLE", [warning], [], False
        ),
        "incidents": [],
        "records": [],
        "rawEntries": [],
        "error": error,
    }


async def analyze(environment: str, window: str) -> dict:
    key = (environment, window)
    now = time.monotonic()
    cached = _analysis_cache.get(key)
    if cached and now - cached[0] < BLAST_RADIUS_CACHE_TTL_SECONDS:
        return cached[1]
    lock = _analysis_locks.setdefault(key, asyncio.Lock())
    async with lock:
        now = time.monotonic()
        cached = _analysis_cache.get(key)
        if cached and now - cached[0] < BLAST_RADIUS_CACHE_TTL_SECONDS:
            return cached[1]
        generated_at = datetime.now(timezone.utc)
        duration = timedelta(seconds=WINDOW_SECONDS[window])
        current_start = generated_at - duration
        comparison_start = current_start - duration
        selector = selector_for_blast_radius_environment(environment)
        query_limit = BLAST_RADIUS_QUERY_LIMIT
        try:
            failure_entries = await _query_window(
                _failure_query(selector), comparison_start, generated_at, query_limit
            )
            entries = []
            failure_query_truncated, failure_limit_reached = _merge_entries(
                entries, failure_entries, query_limit, query_limit
            )
            partial_reasons = []
            if failure_query_truncated or failure_limit_reached:
                partial_reasons.append("failure query reached the Loki result limit")

            request_ids = sorted({
                entry["request_id"] for entry in failure_entries if entry.get("request_id")
            })
            request_batches = _batches(request_ids, REQUEST_ID_BATCH_SIZE)
            remaining = query_limit - len(entries)
            number_of_batches = min(
                len(request_batches), MAX_REQUEST_ID_BATCHES, remaining
            )
            if number_of_batches < len(request_batches):
                partial_reasons.append("request correlation was capped")
            if request_batches and not number_of_batches:
                partial_reasons.append("request context could not be queried within the result budget")
            if number_of_batches:
                per_batch_limit = max(1, remaining // number_of_batches)
                for batch in request_batches[:number_of_batches]:
                    context_entries = await _query_window(
                        _request_context_query(selector, batch),
                        comparison_start,
                        generated_at,
                        per_batch_limit,
                    )
                    context_query_truncated, context_limit_reached = _merge_entries(
                        entries, context_entries, query_limit, per_batch_limit
                    )
                    if context_query_truncated or context_limit_reached:
                        partial_reasons.append("request-context query reached its result limit")

            records = _request_records(entries)
            endpoints = sorted({
                record["endpoint"] for record in records
                if record["failed"] and record["endpoint"]
            })
            endpoint_patterns = []
            matched_endpoints = []
            for endpoint in endpoints:
                if len(endpoint_patterns) >= MAX_ENDPOINT_PATTERNS:
                    break
                candidate = endpoint_patterns + [_endpoint_pattern(endpoint)]
                pattern_length = len("(?i)(?:" + "|".join(candidate) + ")")
                if pattern_length > MAX_ENDPOINT_PATTERN_LENGTH:
                    break
                endpoint_patterns.append(candidate[-1])
                matched_endpoints.append(endpoint)
            if len(endpoint_patterns) < len(endpoints):
                partial_reasons.append("successful-request endpoint matching was capped")
            remaining = query_limit - len(entries)
            if endpoint_patterns and remaining:
                success_query = _success_endpoint_query(selector, matched_endpoints)
                success_entries = await _query_window(
                    success_query, comparison_start, generated_at, remaining
                )
                success_query_truncated, success_limit_reached = _merge_entries(
                    entries, success_entries, query_limit, remaining
                )
                if success_query_truncated or success_limit_reached:
                    partial_reasons.append("successful-request query reached its result limit")
                records = _request_records(entries)
            elif endpoints:
                partial_reasons.append("successful-request evidence could not be queried within the result budget")

            current_probe, previous_probe = await asyncio.gather(
                _query_window(selector, current_start, generated_at, 1),
                _query_window(selector, comparison_start, current_start, 1),
            )
        except HTTPException as exc:
            result = unavailable_analysis(environment, window, str(exc.detail))
            _analysis_cache[key] = (time.monotonic(), result)
            return result

        current_has_logs = bool(current_probe) or any(
            current_start <= _parse_timestamp(entry["timestamp"]) <= generated_at
            for entry in entries if entry.get("timestamp")
        )
        previous_has_logs = bool(previous_probe) or any(
            comparison_start <= _parse_timestamp(entry["timestamp"]) < current_start
            for entry in entries if entry.get("timestamp")
        )
        has_logs = current_has_logs or previous_has_logs
        if not current_has_logs:
            partial_reasons.append("current comparison window has no observed log entries")
        if not previous_has_logs:
            partial_reasons.append("previous comparison window has no observed log entries")
        unparsed_count = len({
            _entry_key(entry)
            for entry in entries + current_probe + previous_probe
            if entry.get("level") is None
        })
        if unparsed_count:
            partial_reasons.append(f"{unparsed_count} lines did not match the existing Logback parser")
        data_status = (
            "NO_DATA" if not has_logs
            else "PARTIAL" if partial_reasons
            else "AVAILABLE"
        )
        incidents = _build_incidents(
            records, entries, current_start, generated_at, comparison_start, current_start,
            allow_resolved=data_status == "AVAILABLE",
        )
        warnings = (
            ["Analysis is partial: " + "; ".join(partial_reasons) + ". Counts may be lower bounds."]
            if data_status == "PARTIAL" else []
        )
        if not has_logs:
            warnings.append(
                "No log data was returned; absence of logs is not evidence of healthy operation."
            )
        result = {
            "overview": _make_overview(
                environment, window, generated_at, data_status, warnings, incidents, has_logs,
            ),
            "incidents": incidents,
            "records": records,
            "rawEntries": entries,
            "windowCoverage": {
                "current": current_has_logs,
                "previous": previous_has_logs,
            },
            "partialReasons": partial_reasons,
            "comparisonWindow": {
                "start": comparison_start,
                "currentStart": current_start,
                "end": generated_at,
            },
        }
        _analysis_cache[key] = (time.monotonic(), result)
        expired = [
            cache_key for cache_key, (cached_at, _) in _analysis_cache.items()
            if time.monotonic() - cached_at >= BLAST_RADIUS_CACHE_TTL_SECONDS
        ]
        for cache_key in expired:
            _analysis_cache.pop(cache_key, None)
        return result


def _incident_or_404(analysis: dict, incident_id: str) -> dict:
    data_status = analysis["overview"]["dataStatus"]
    if data_status == "UNAVAILABLE":
        raise HTTPException(status_code=503, detail="Incident data is unavailable from Loki")
    if data_status == "NO_DATA":
        raise HTTPException(status_code=503, detail="No incident evidence is available in Loki")
    incident = next(
        (item for item in analysis["incidents"] if item["incidentId"] == incident_id), None
    )
    if not incident:
        if data_status == "PARTIAL":
            raise HTTPException(
                status_code=503,
                detail="Incident was not found in partial results; absence cannot be confirmed",
            )
        raise HTTPException(status_code=404, detail="Incident not found in the selected window")
    return incident


def incident_details(analysis: dict, incident_id: str) -> dict:
    incident = _incident_or_404(analysis, incident_id)
    nodes = []
    edges = []
    integration_id = None
    if incident["integration"]:
        integration_id = "integration-" + hashlib.sha256(
            incident["integration"].casefold().encode("utf-8")
        ).hexdigest()[:10]
        nodes.append({
            "id": integration_id,
            "type": "INTEGRATION",
            "label": incident["integration"],
            "status": incident["status"],
            "failedRequests": incident["failedRequests"],
        })
    api_ids = {}
    for endpoint in incident["endpoints"]:
        api_id = "api-" + hashlib.sha256(endpoint.encode("utf-8")).hexdigest()[:10]
        api_ids[endpoint] = api_id
        nodes.append({
            "id": api_id,
            "type": "API",
            "label": endpoint,
            "status": "ACTIVE" if incident["failedRequests"] else incident["status"],
            "failedRequests": incident["endpointFailureCounts"].get(endpoint, 0),
        })
        if integration_id:
            edges.append({
                "source": integration_id,
                "target": api_id,
                "relationship": "AFFECTED_ENDPOINT",
                "confidence": "CONFIRMED",
                "evidence": ["The endpoint and integration were observed in the same correlated request logs."],
            })
    error_id = "error-" + incident["fingerprint"][3:].lower()
    nodes.append({
        "id": error_id,
        "type": "ERROR_SIGNATURE",
        "label": incident["dominantError"],
        "status": incident["status"],
        "failedRequests": incident["failedRequests"],
    })
    for api_id in api_ids.values():
        edges.append({
            "source": api_id,
            "target": error_id,
            "relationship": "OBSERVED_ERROR",
            "confidence": "CONFIRMED",
            "evidence": ["The error signature was observed on this endpoint in correlated request logs."],
        })
    if incident["users"]:
        nodes.append({
            "id": "affected-users",
            "type": "USER_GROUP",
            "label": "Affected users",
            "status": incident["status"],
            "count": len(incident["users"]),
        })
        edges.append({
            "source": error_id,
            "target": "affected-users",
            "relationship": "AFFECTED_USERS",
            "confidence": "CONFIRMED",
            "evidence": ["Pseudonymized user identifiers co-occurred with matching failed requests."],
        })
    if incident["upstream"]:
        upstream_id = "upstream-" + hashlib.sha256(
            incident["upstream"].casefold().encode("utf-8")
        ).hexdigest()[:10]
        nodes.append({
            "id": upstream_id,
            "type": "UPSTREAM_DEPENDENCY",
            "label": incident["upstream"],
            "status": incident["status"],
            "failedRequests": incident["failedRequests"],
        })
        if integration_id:
            edges.append({
                "source": integration_id,
                "target": upstream_id,
                "relationship": "UPSTREAM_DEPENDENCY",
                "confidence": "SUSPECTED",
                "evidence": ["An upstream identifier co-occurred with the integration; causality is not established."],
            })
        else:
            edges.append({
                "source": error_id,
                "target": upstream_id,
                "relationship": "OBSERVED_UPSTREAM",
                "confidence": "SUSPECTED",
                "evidence": ["An upstream identifier co-occurred with matching failures; causality is not established."],
            })

    latest_success_by_endpoint = {}
    for success in incident["successes"]:
        endpoint = success["endpoint"]
        current = latest_success_by_endpoint.get(endpoint)
        if current is None or _parse_timestamp(success["timestamp"]) > _parse_timestamp(current["timestamp"]):
            latest_success_by_endpoint[endpoint] = success

    return {
        "incident": {
            key: value for key, value in incident.items()
            if key in {
                "incidentId", "integration", "serviceName", "category", "severity", "status",
                "dominantError", "firstSeen", "lastSeen", "durationSeconds",
                "failedRequests", "affectedApis", "affectedUsers", "trend", "sparkline",
            }
        },
        "classification": {
            "category": incident["category"],
            "confidence": (
                "HIGH" if incident["classificationEvidence"][0].startswith("Authentication")
                or incident["classificationEvidence"][0].startswith("Database")
                or incident["classificationEvidence"][0].startswith("Network")
                else "MEDIUM" if incident["category"] in {"VENDOR", "APPLICATION"}
                else "LOW"
            ),
            "evidence": incident["classificationEvidence"],
        },
        "fingerprints": [{
            "fingerprint": incident["fingerprint"],
            "label": incident["dominantError"],
            "failedRequests": incident["failedRequests"],
        }],
        "endpoints": [
            {"endpoint": endpoint, "failedRequests": incident["endpointFailureCounts"].get(endpoint, 0)}
            for endpoint in incident["endpoints"]
        ],
        "impact": {
            "failedRequests": incident["failedRequests"],
            "affectedApis": incident["affectedApis"],
            "affectedUsers": incident["affectedUsers"],
            "firstSeen": incident["firstSeen"],
            "lastSeen": incident["lastSeen"],
            "durationSeconds": incident["durationSeconds"],
            "relatedIntegrations": [incident["integration"]] if incident["integration"] else [],
            "affectedLeads": None,
        },
        "recoveryEvidence": [
            f"Successful request observed on {endpoint} at {success['timestamp']} after its latest failure."
            for endpoint, success in sorted(latest_success_by_endpoint.items())
        ],
        "graph": {"nodes": nodes, "edges": edges},
        "timeline": incident["events"],
        "correlationEvidence": [{
            "fingerprint": incident["fingerprint"],
            "relationship": "MATCHING_ERROR_FINGERPRINT",
            "confidence": "CONFIRMED",
            "explanation": "Requests share a fingerprint built from error category, exception, upstream/integration evidence, and normalized message.",
        }, *incident["relatedIncidents"]],
        "recommendedActions": [_recommended_action(incident)],
        "warnings": analysis["overview"]["warnings"] + (
            ["Successful-request evidence was insufficient to confirm recovery."]
            if incident["status"] in {"ACTIVE", "UNKNOWN"} and not incident["successes"]
            else []
        ) + (
            ["Related incident evidence was capped at 20 items."]
            if incident["relatedIncidentsTruncated"] else []
        ),
    }


def incident_logs(analysis: dict, incident_id: str, node_id: str | None,
                  fingerprint: str | None, endpoint: str | None,
                  offset: int, limit: int) -> dict:
    incident = _incident_or_404(analysis, incident_id)
    entries = incident["rawEntries"]
    if fingerprint and fingerprint != incident["fingerprint"]:
        entries = []
    if endpoint:
        normalized = normalize_endpoint(endpoint)
        entries = [
            entry for entry in entries
            if any(
                (fields := parse_request_fields(entry, marker)) is not None
                and normalize_endpoint(fields.get("uri")) == normalized
                for marker in ("START", "END")
            )
        ]
    if node_id:
        node = next(
            (node for node in incident_details(analysis, incident_id)["graph"]["nodes"]
             if node["id"] == node_id),
            None,
        )
        if node is None:
            raise HTTPException(status_code=400, detail="nodeId does not belong to this incident")
        if node["type"] == "API":
            entries = [
                entry for entry in entries
                if any(
                    (fields := parse_request_fields(entry, marker)) is not None
                    and normalize_endpoint(fields.get("uri")) == node["label"]
                    for marker in ("START", "END")
                )
            ]
        elif node["type"] == "ERROR_SIGNATURE":
            entries = [
                entry for entry in entries
                if entry.get("level") == "ERROR" or entry.get("exception")
            ]
    safe_entries = [
        {
            "timestamp": entry.get("timestamp"),
            "level": entry.get("level"),
            "logger": entry.get("logger"),
            "requestId": entry.get("request_id"),
            "message": _safe_message(entry.get("message") or ""),
        }
        for entry in entries
    ]
    return {
        "incidentId": incident_id,
        "environment": analysis["overview"]["environment"],
        "offset": offset,
        "limit": limit,
        "returnedEntries": len(safe_entries[offset:offset + limit]),
        "totalEntries": len(safe_entries),
        "truncatedPossible": analysis["overview"]["dataStatus"] == "PARTIAL",
        "entries": safe_entries[offset:offset + limit],
    }


def incident_users(analysis: dict, incident_id: str, offset: int, limit: int) -> dict:
    incident = _incident_or_404(analysis, incident_id)
    by_user: dict[str, list[dict]] = defaultdict(list)
    for event in incident["events"]:
        if event["window"] != "CURRENT":
            continue
        if event["userId"]:
            by_user[event["userId"]].append(event)
    users = []
    for user_id, events in by_user.items():
        events.sort(key=lambda event: event["timestamp"])
        users.append({
            "userId": user_id,
            "failedRequests": len({event["requestId"] for event in events if event["requestId"]})
            + sum(event["requestId"] is None for event in events),
            "affectedEndpoints": sorted({
                event["endpoint"] for event in events if event["endpoint"]
            }),
            "firstFailure": events[0]["timestamp"],
            "lastFailure": events[-1]["timestamp"],
            "requestIds": sorted({event["requestId"] for event in events if event["requestId"]}),
        })
    users.sort(key=lambda user: (-user["failedRequests"], user["userId"]))
    return {
        "incidentId": incident_id,
        "environment": analysis["overview"]["environment"],
        "offset": offset,
        "limit": limit,
        "totalUsers": len(users) if analysis["overview"]["dataStatus"] != "PARTIAL" else None,
        "truncatedPossible": analysis["overview"]["dataStatus"] == "PARTIAL",
        "users": users[offset:offset + limit],
    }
