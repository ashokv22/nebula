import asyncio
import hashlib
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from blast_radius.service import (
    WINDOW_SECONDS,
    _endpoint_query_pattern,
    _entry_key,
    _query_window,
    _parse_timestamp,
    _safe_user_id,
    normalize_endpoint,
)
from core.config import (
    BLAST_RADIUS_API_DEGRADED_5XX_FAILURES,
    BLAST_RADIUS_CACHE_TTL_SECONDS,
    BLAST_RADIUS_CRITICAL_FAILURES,
    BLAST_RADIUS_CRITICAL_USERS,
    BLAST_RADIUS_HIGH_FAILURES,
    BLAST_RADIUS_HIGH_USERS,
    BLAST_RADIUS_QUERY_LIMIT,
    selector_for_blast_radius_environment,
)
from lens.parser import parse_request_fields

_watchlist_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_watchlist_locks: dict[tuple[str, str], asyncio.Lock] = {}


def _failure_marker_query(selector: str) -> str:
    pattern = (
        r"(?i)\bREQ END\s*\|.*"
        r"\b(?:status(?:code)?|httpstatus)\s*=\s*[45]\d{2}\b"
    )
    return selector + " |~ " + json.dumps(pattern)


def _success_marker_query(selector: str, endpoints: list[str]) -> str:
    return (
        selector + ' |= "REQ END" |~ '
        + json.dumps(_endpoint_query_pattern(endpoints))
        + " |~ "
        + json.dumps(r"(?i)\b(?:status(?:code)?|httpstatus)\s*=\s*[1-3]\d{2}\b")
    )


def _api_identity(method: str, endpoint: str) -> str:
    identity = f"{method}\n{endpoint}".encode("utf-8")
    return "API-" + hashlib.sha256(identity).hexdigest()[:16].upper()


def _request_records(
    entries: list[dict], successful: bool = False
) -> tuple[list[dict], int]:
    records = []
    invalid_entries = 0
    for entry in entries:
        message = entry.get("message") or ""
        fields = None
        if "REQ END" in message:
            fields = parse_request_fields(entry, "END")
        if not fields or fields.get("status") is None:
            if "REQ END" in message:
                invalid_entries += 1
            continue
        status = fields["status"]
        if (successful and not 100 <= status <= 399) or (
            not successful and not 400 <= status <= 599
        ):
            continue
        method = (fields.get("method") or "").strip().upper()
        endpoint = normalize_endpoint(fields.get("uri"))
        if not method or not re.fullmatch(r"[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}", method):
            invalid_entries += 1
            continue
        if not endpoint:
            invalid_entries += 1
            continue
        try:
            timestamp = _parse_timestamp(entry["timestamp"])
        except (KeyError, TypeError, ValueError):
            invalid_entries += 1
            continue
        user = _safe_user_id(entry.get("user"))
        request_id = entry.get("request_id")
        records.append({
            "method": method,
            "endpoint": endpoint,
            "status": status,
            "requestId": (
                request_id.strip()
                if isinstance(request_id, str) and request_id.strip()
                else None
            ),
            "userId": user,
            "timestamp": timestamp.isoformat(),
            "entryKey": _entry_key(entry),
        })

    deduplicated = {}
    for record in sorted(records, key=lambda item: (item["timestamp"], item["requestId"] or "")):
        key = ("request", record["requestId"]) if record["requestId"] else (
            "entry", record["entryKey"]
        )
        deduplicated[key] = record
    return list(deduplicated.values()), invalid_entries


def _in_window(record: dict, start: datetime, end: datetime) -> bool:
    timestamp = _parse_timestamp(record["timestamp"])
    return start <= timestamp <= end


def _failure_trend(
    current: int, previous: int, comparison_seconds: int, data_status: str
) -> dict:
    if data_status != "AVAILABLE" or previous == 0:
        direction = "UNKNOWN"
        change_percent = None
    elif current > previous:
        direction = "WORSENING"
        change_percent = round((current - previous) / previous * 100, 2)
    elif current < previous:
        direction = "IMPROVING"
        change_percent = round((current - previous) / previous * 100, 2)
    else:
        direction = "STABLE"
        change_percent = 0.0
    return {
        "direction": direction,
        "currentFailures": current,
        "previousFailures": previous,
        "changePercent": change_percent,
        "comparisonWindowSeconds": comparison_seconds,
    }


def _condition(
    current: list[dict],
    previous: list[dict],
    successes_current: list[dict],
    affected_users: int | None,
    data_status: str,
) -> str:
    if data_status != "AVAILABLE":
        return "UNKNOWN"
    if not current:
        return "RESOLVED" if previous and successes_current else "UNKNOWN"
    if len(current) >= BLAST_RADIUS_CRITICAL_FAILURES:
        return "CRITICAL"
    if affected_users is not None and affected_users >= BLAST_RADIUS_CRITICAL_USERS:
        return "CRITICAL"
    server_errors = sum(record["status"] >= 500 for record in current)
    if (
        server_errors >= BLAST_RADIUS_API_DEGRADED_5XX_FAILURES
        or len(current) >= BLAST_RADIUS_HIGH_FAILURES
    ):
        return "DEGRADED"
    if affected_users is None:
        return "UNKNOWN"
    if affected_users >= BLAST_RADIUS_HIGH_USERS:
        return "DEGRADED"
    return "NORMAL"


def _sparkline(records: list[dict], start: datetime, end: datetime) -> list[dict]:
    counts = [0] * 6
    span = max((end - start).total_seconds(), 1)
    for record in records:
        timestamp = _parse_timestamp(record["timestamp"])
        index = min(5, max(0, int((timestamp - start).total_seconds() / span * 6)))
        counts[index] += 1
    step = (end - start) / 6
    return [
        {"timestamp": (start + step * index).isoformat(), "count": count}
        for index, count in enumerate(counts)
    ]


def _dedupe_reliable(records: list[dict]) -> bool:
    return all(record["requestId"] for record in records)


async def _load_watchlist(environment: str, window: str) -> dict:
    generated_at = datetime.now(timezone.utc)
    duration = timedelta(seconds=WINDOW_SECONDS[window])
    current_start = generated_at - duration
    previous_start = current_start - duration
    selector = selector_for_blast_radius_environment(environment)
    query_limit = BLAST_RADIUS_QUERY_LIMIT
    warnings = []

    try:
        failure_entries, current_probe, previous_probe = await asyncio.gather(
            _query_window(
                _failure_marker_query(selector), previous_start, generated_at, query_limit
            ),
            _query_window(selector, current_start, generated_at, 1),
            _query_window(selector, previous_start, current_start, 1),
        )
        failure_records, invalid_failures = _request_records(failure_entries)
        if len(failure_entries) >= query_limit:
            warnings.append("Failed-request query reached the Loki result limit.")
        if invalid_failures:
            warnings.append(
                f"{invalid_failures} failed request markers lacked parseable method, endpoint, status, or timestamp."
            )
        if not current_probe:
            warnings.append("Current-window log coverage could not be confirmed.")
        if not previous_probe:
            warnings.append("Previous-window log coverage could not be confirmed.")

        used_entries = len(failure_entries)
        endpoints = sorted({record["endpoint"] for record in failure_records})
        success_records = []
        if endpoints and used_entries < query_limit:
            remaining = query_limit - used_entries
            success_entries = await _query_window(
                _success_marker_query(selector, endpoints),
                previous_start,
                generated_at,
                remaining,
            )
            success_records, invalid_successes = _request_records(
                success_entries, successful=True
            )
            used_entries += len(success_entries)
            if len(success_entries) >= remaining:
                warnings.append("Successful-request query reached the remaining evidence limit.")
            if invalid_successes:
                warnings.append(
                    f"{invalid_successes} successful request markers lacked parseable method, endpoint, status, or timestamp."
                )
        elif endpoints:
            warnings.append("Successful-request evidence could not be queried within the evidence limit.")

        if not failure_entries and not current_probe and not previous_probe:
            data_status = "NO_DATA"
        elif warnings:
            data_status = "PARTIAL"
        else:
            data_status = "AVAILABLE"
    except HTTPException as exc:
        return {
            "environment": environment,
            "window": window,
            "generatedAt": generated_at,
            "dataStatus": "UNAVAILABLE",
            "warnings": [str(exc.detail)],
            "failures": [],
            "successes": [],
            "currentStart": current_start,
            "previousStart": previous_start,
            "comparisonSeconds": int(duration.total_seconds()),
        }

    return {
        "environment": environment,
        "window": window,
        "generatedAt": generated_at,
        "dataStatus": data_status,
        "warnings": warnings,
        "failures": failure_records,
        "successes": success_records,
        "currentStart": current_start,
        "previousStart": previous_start,
        "comparisonSeconds": int(duration.total_seconds()),
    }


async def _cached_watchlist(environment: str, window: str) -> dict:
    key = (environment, window)
    cached = _watchlist_cache.get(key)
    now = time.monotonic()
    if cached and now - cached[0] < BLAST_RADIUS_CACHE_TTL_SECONDS:
        return cached[1]
    lock = _watchlist_locks.setdefault(key, asyncio.Lock())
    async with lock:
        now = time.monotonic()
        cached = _watchlist_cache.get(key)
        if cached and now - cached[0] < BLAST_RADIUS_CACHE_TTL_SECONDS:
            return cached[1]
        result = await _load_watchlist(environment, window)
        _watchlist_cache[key] = (time.monotonic(), result)
        expired = [
            cache_key
            for cache_key, (cached_at, _) in _watchlist_cache.items()
            if time.monotonic() - cached_at >= BLAST_RADIUS_CACHE_TTL_SECONDS
        ]
        for cache_key in expired:
            _watchlist_cache.pop(cache_key, None)
        return result


def _build_api_groups(
    analysis: dict,
    status: int | None,
    method: str | None,
) -> list[dict]:
    failures: dict[tuple[str, str], list[dict]] = defaultdict(list)
    successes: dict[tuple[str, str], list[dict]] = defaultdict(list)
    current_start = analysis["currentStart"]
    previous_start = analysis["previousStart"]
    generated_at = analysis["generatedAt"]
    for record in analysis["failures"]:
        if status is not None and record["status"] != status:
            continue
        if method and record["method"] != method:
            continue
        failures[(record["method"], record["endpoint"])].append(record)
    for record in analysis["successes"]:
        if method and record["method"] != method:
            continue
        successes[(record["method"], record["endpoint"])].append(record)

    groups = []
    for key, all_failures in failures.items():
        api_method, endpoint = key
        current = [r for r in all_failures if _in_window(r, current_start, generated_at)]
        previous = [
            r for r in all_failures
            if _in_window(r, previous_start, current_start)
            and _parse_timestamp(r["timestamp"]) < current_start
        ]
        successes_current = [
            r for r in successes.get(key, [])
            if _in_window(r, current_start, generated_at)
        ]
        all_observed = current + previous
        users_complete = all(record["userId"] is not None for record in current)
        user_ids = {record["userId"] for record in current if record["userId"]}
        affected_users = len(user_ids) if users_complete else None
        trend = _failure_trend(
            len(current), len(previous), analysis["comparisonSeconds"],
            analysis["dataStatus"],
        )
        api_successes = successes.get(key, [])
        current_successes = [
            r for r in api_successes if _in_window(r, current_start, generated_at)
        ]
        all_current_failures = [
            r for r in analysis["failures"]
            if r["method"] == api_method
            and r["endpoint"] == endpoint
            and _in_window(r, current_start, generated_at)
        ]
        reliable_rate = (
            analysis["dataStatus"] == "AVAILABLE"
            and _dedupe_reliable(all_current_failures + current_successes)
            and not (
                {r["requestId"] for r in all_current_failures}
                & {r["requestId"] for r in current_successes}
            )
        )
        total_requests = (
            len(all_current_failures) + len(current_successes)
            if reliable_rate else None
        )
        failure_rate = (
            round(len(current) / total_requests * 100, 2)
            if total_requests else None
        )
        status_distribution = Counter(str(record["status"]) for record in current)
        timestamps = sorted(_parse_timestamp(r["timestamp"]) for r in all_observed)
        first_seen = timestamps[0].isoformat() if timestamps else None
        last_seen = timestamps[-1].isoformat() if timestamps else None
        observed_duration = (
            int((timestamps[-1] - timestamps[0]).total_seconds())
            if len(timestamps) > 1 else 0
        )
        groups.append({
            "apiId": _api_identity(api_method, endpoint),
            "method": api_method,
            "endpoint": endpoint,
            "condition": _condition(
                current, previous, successes_current, affected_users,
                analysis["dataStatus"],
            ),
            "trend": trend["direction"],
            "totalRequests": total_requests,
            "failedRequests": len(current),
            "failureRate": failure_rate,
            "failureRateAvailable": failure_rate is not None,
            "affectedUsers": affected_users,
            "uniqueRequestIds": (
                len({r["requestId"] for r in current})
                if all(r["requestId"] for r in current) else None
            ),
            "statusDistribution": dict(sorted(status_distribution.items())),
            "firstSeen": first_seen,
            "lastSeen": last_seen,
            "observedDurationSeconds": observed_duration,
            "trendData": trend,
            "sparkline": _sparkline(current, current_start, generated_at),
        })
    return groups


def _sort_api_groups(groups: list[dict], sort_by: str) -> None:
    if sort_by == "rate":
        groups.sort(
            key=lambda group: (
                group["failureRate"] is None,
                -(group["failureRate"] or 0),
                -group["failedRequests"],
                group["apiId"],
            )
        )
    elif sort_by == "recent":
        groups.sort(
            key=lambda group: (group["lastSeen"] is None, group["lastSeen"] or ""),
            reverse=True,
        )
    elif sort_by == "trend":
        rank = {"WORSENING": 0, "STABLE": 1, "IMPROVING": 2, "UNKNOWN": 3}
        groups.sort(
            key=lambda group: (
                rank[group["trend"]], -group["failedRequests"], group["apiId"]
            )
        )
    else:
        groups.sort(key=lambda group: (-group["failedRequests"], group["apiId"]))


async def api_failure_watchlist(
    environment: str,
    window: str,
    status: int | None,
    method: str | None,
    condition: str | None,
    sort_by: str,
    offset: int,
    limit: int,
) -> dict:
    analysis = await _cached_watchlist(environment, window)
    if analysis["dataStatus"] in {"NO_DATA", "UNAVAILABLE"}:
        summary = {
            "totalApis": None,
            "failedRequests": None,
            "affectedUsers": None,
            "criticalApis": None,
            "degradedApis": None,
            "improvingApis": None,
        }
        return {
            "environment": environment,
            "window": window,
            "generatedAt": analysis["generatedAt"].isoformat(),
            "dataStatus": analysis["dataStatus"],
            "summary": summary,
            "pagination": {
                "offset": offset,
                "limit": limit,
                "total": None,
                "hasMore": None,
                "isExact": False,
            },
            "apis": [],
            "warnings": analysis["warnings"],
        }

    groups = _build_api_groups(analysis, status, method.upper() if method else None)
    if condition:
        groups = [group for group in groups if group["condition"] == condition]
    _sort_api_groups(groups, sort_by)
    exact = analysis["dataStatus"] == "AVAILABLE"
    current_failures = [
        record for record in analysis["failures"]
        if (status is None or record["status"] == status)
        and (method is None or record["method"] == method.upper())
        and _in_window(record, analysis["currentStart"], analysis["generatedAt"])
    ]
    selected_records = [
        record for record in current_failures
        if any(
            group["apiId"] == _api_identity(record["method"], record["endpoint"])
            for group in groups
        )
    ]
    summary_users_complete = all(record["userId"] is not None for record in selected_records)
    summary = {
        "totalApis": len(groups) if exact else None,
        "failedRequests": sum(group["failedRequests"] for group in groups) if exact else None,
        "affectedUsers": (
            len({record["userId"] for record in selected_records})
            if exact and summary_users_complete else None
        ),
        "criticalApis": sum(group["condition"] == "CRITICAL" for group in groups) if exact else None,
        "degradedApis": sum(group["condition"] == "DEGRADED" for group in groups) if exact else None,
        "improvingApis": sum(group["trend"] == "IMPROVING" for group in groups) if exact else None,
    }
    return {
        "environment": environment,
        "window": window,
        "generatedAt": analysis["generatedAt"].isoformat(),
        "dataStatus": analysis["dataStatus"],
        "summary": summary,
        "pagination": {
            "offset": offset,
            "limit": limit,
            "total": len(groups) if exact else None,
            "hasMore": offset + limit < len(groups) if exact else None,
            "isExact": exact,
        },
        "apis": groups[offset:offset + limit],
        "warnings": analysis["warnings"],
    }
