import asyncio
import hashlib
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from blast_radius import service
from fastapi import HTTPException

from blast_radius.service import (
    MAX_REQUEST_ID_BATCHES,
    REQUEST_ID_BATCH_SIZE,
    WINDOW_SECONDS,
    _batches,
    _endpoint_query_pattern,
    _entry_key,
    _merge_entries,
    _query_window,
    _parse_timestamp,
    _request_context_query,
    _safe_user_id,
    normalize_endpoint,
)
from core.config import (
    BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES,
    BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURE_RATE,
    BLAST_RADIUS_API_ABNORMAL_4XX_MIN_SAMPLE_REQUESTS,
    BLAST_RADIUS_API_DEGRADED_5XX_FAILURES,
    BLAST_RADIUS_CACHE_TTL_SECONDS,
    BLAST_RADIUS_CRITICAL_FAILURES,
    BLAST_RADIUS_CRITICAL_USERS,
    BLAST_RADIUS_HIGH_USERS,
    BLAST_RADIUS_QUERY_LIMIT,
    selector_for_blast_radius_environment,
)
from lens.parser import parse_request_fields

_watchlist_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_watchlist_locks: dict[tuple[str, str], asyncio.Lock] = {}
MAX_CONDITION_REQUEST_IDS = REQUEST_ID_BATCH_SIZE * MAX_REQUEST_ID_BATCHES
EXPECTED_CLIENT_VALIDATION = re.compile(
    r"(?i)(?:MethodArgumentNotValid|ConstraintViolation|BindException|"
    r"HttpMessageNotReadable|MissingServletRequestParameter|TypeMismatch|"
    r"ConversionFailed|InvalidFormat|NoHandlerFound|NoResourceFound)"
)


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
    observed_users: int,
    total_requests: int | None,
    api_id: str,
    condition_evidence: dict[str, dict],
    data_status: str,
) -> str:
    if data_status != "AVAILABLE":
        return "UNKNOWN"
    if not current:
        return "RESOLVED" if previous and successes_current else "UNKNOWN"
    if len(current) >= BLAST_RADIUS_CRITICAL_FAILURES:
        return "CRITICAL"
    if observed_users >= BLAST_RADIUS_CRITICAL_USERS:
        return "CRITICAL"
    server_errors = sum(record["status"] >= 500 for record in current)
    if server_errors >= BLAST_RADIUS_API_DEGRADED_5XX_FAILURES:
        return "DEGRADED"
    if observed_users >= BLAST_RADIUS_HIGH_USERS:
        return "DEGRADED"
    client_errors = [record for record in current if 400 <= record["status"] < 500]
    if len(client_errors) >= BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES:
        evidence = condition_evidence.get(api_id)
        if not evidence or not evidence.get("coverageComplete"):
            return "UNKNOWN"
        abnormal_ids = evidence["abnormalRequestIds"]
        if (
            len(abnormal_ids) >= BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES
            and total_requests is not None
            and total_requests >= BLAST_RADIUS_API_ABNORMAL_4XX_MIN_SAMPLE_REQUESTS
            and len(abnormal_ids) / total_requests
            >= BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURE_RATE
        ):
            return "DEGRADED"
        if abnormal_ids:
            return "UNKNOWN"
        if not evidence.get("complete"):
            return "UNKNOWN"
    if affected_users is None:
        return "UNKNOWN"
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


def _client_error_candidates(
    failures: list[dict],
    current_start: datetime,
    generated_at: datetime,
) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for record in failures:
        if (
            400 <= record["status"] < 500
            and _in_window(record, current_start, generated_at)
        ):
            grouped[_api_identity(record["method"], record["endpoint"])].append(record)
    return {
        api_id: records
        for api_id, records in grouped.items()
        if len(records) >= BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES
    }


def _classify_client_error_request(
    entries: list[dict],
    endpoint: str,
) -> str:
    errors = [
        entry for entry in entries
        if entry.get("level") == "ERROR" or entry.get("exception")
    ]
    if not errors:
        return "UNKNOWN"

    integration = service._integration_for(errors)
    upstream = service._upstream_for(errors)
    outcomes = []
    for entry in errors:
        category, _ = service._category(
            [entry], endpoint, integration, upstream
        )
        if category == "AUTHENTICATION" or EXPECTED_CLIENT_VALIDATION.search(
            f'{entry.get("exception") or ""} {entry.get("message") or ""}'
        ):
            outcomes.append("EXPECTED")
        elif (
            entry.get("exception")
            or integration
            or upstream
            or category in {"VENDOR", "NETWORK", "DATABASE"}
        ):
            outcomes.append("ABNORMAL")
        else:
            outcomes.append("UNKNOWN")
    if "ABNORMAL" in outcomes:
        return "ABNORMAL"
    if "UNKNOWN" in outcomes:
        return "UNKNOWN"
    return "EXPECTED"


async def _load_client_error_evidence(
    environment: str,
    candidates: dict[str, list[dict]],
    start: datetime,
    end: datetime,
    remaining_entry_limit: int,
) -> tuple[dict[str, dict], list[dict], list[str], bool]:
    if not candidates:
        return {}, [], [], True

    ids_by_api = {
        api_id: {
            record["requestId"]
            for record in records
            if record.get("requestId")
        }
        for api_id, records in candidates.items()
    }
    missing_ids_by_api = {
        api_id
        for api_id, records in candidates.items()
        if any(not record.get("requestId") for record in records)
    }
    requested_ids = sorted({
        request_id
        for request_ids in ids_by_api.values()
        for request_id in request_ids
    })
    warnings = []
    was_truncated = False
    if len(requested_ids) > MAX_CONDITION_REQUEST_IDS:
        requested_ids = requested_ids[:MAX_CONDITION_REQUEST_IDS]
        was_truncated = True
        warnings.append(
            f"Client-error classification was capped at {MAX_CONDITION_REQUEST_IDS} request IDs."
        )
    if missing_ids_by_api:
        warnings.append(
            "Some high-volume 4xx requests have no request ID for error classification."
        )

    entries: list[dict] = []
    if not requested_ids:
        warnings.append("No request IDs were available for high-volume 4xx classification.")
    elif remaining_entry_limit <= 0:
        was_truncated = True
        warnings.append(
            "No remaining evidence budget was available for high-volume 4xx classification."
        )
    else:
        batches = _batches(requested_ids, REQUEST_ID_BATCH_SIZE)
        query_count = min(
            len(batches),
            MAX_REQUEST_ID_BATCHES,
            remaining_entry_limit,
        )
        if query_count < len(batches):
            was_truncated = True
            warnings.append("Client-error classification query batches were capped.")
        batches = batches[:query_count]
        remaining = remaining_entry_limit
        selector = selector_for_blast_radius_environment(environment)
        for index, batch in enumerate(batches):
            batches_left = len(batches) - index
            per_batch_limit = max(1, remaining // batches_left)
            additions = await _query_window(
                _request_context_query(selector, batch),
                start,
                end,
                per_batch_limit,
            )
            truncated, query_limit_reached = _merge_entries(
                entries, additions, remaining_entry_limit, per_batch_limit
            )
            remaining = max(0, remaining_entry_limit - len(entries))
            if truncated or query_limit_reached:
                was_truncated = True
                warnings.append(
                    "Client-error classification context reached the Loki result limit."
                )
            if remaining == 0 and index + 1 < len(batches):
                was_truncated = True
                warnings.append(
                    "Remaining client-error classification batches could not fit the evidence budget."
                )
                break

    entries_by_request_id: dict[str, list[dict]] = defaultdict(list)
    for entry in entries:
        request_id = entry.get("request_id")
        if request_id:
            entries_by_request_id[request_id].append(entry)
    returned_ids = set(entries_by_request_id)
    missing_returned_ids = set(requested_ids) - returned_ids
    if missing_returned_ids:
        warnings.append(
            f"Client-error context was unavailable for {len(missing_returned_ids)} failed request IDs."
        )

    evidence = {}
    for api_id, records in candidates.items():
        abnormal_ids = set()
        expected_ids = set()
        unknown_ids = set()
        for record in records:
            request_id = record.get("requestId")
            if not request_id or request_id not in entries_by_request_id:
                unknown_ids.add(request_id or "")
                continue
            outcome = _classify_client_error_request(
                entries_by_request_id[request_id],
                record["endpoint"],
            )
            if outcome == "ABNORMAL":
                abnormal_ids.add(request_id)
            elif outcome == "EXPECTED":
                expected_ids.add(request_id)
            else:
                unknown_ids.add(request_id)
        coverage_complete = (
            api_id not in missing_ids_by_api
            and not was_truncated
            and not (ids_by_api[api_id] & missing_returned_ids)
        )
        evidence[api_id] = {
            "coverageComplete": coverage_complete,
            "complete": coverage_complete and not unknown_ids,
            "abnormalRequestIds": abnormal_ids,
            "expectedRequestIds": expected_ids,
            "unknownRequestIds": unknown_ids,
        }

    context_complete = (
        not was_truncated
        and not missing_ids_by_api
        and not missing_returned_ids
    )
    return evidence, entries, list(dict.fromkeys(warnings)), context_complete


async def _load_watchlist(environment: str, window: str) -> dict:
    generated_at = datetime.now(timezone.utc)
    duration = timedelta(seconds=WINDOW_SECONDS[window])
    current_start = generated_at - duration
    previous_start = current_start - duration
    selector = selector_for_blast_radius_environment(environment)
    query_limit = BLAST_RADIUS_QUERY_LIMIT
    warnings = []
    condition_warnings = []
    request_context_entries = []
    request_context_complete = False
    condition_evidence = {}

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

        candidates = _client_error_candidates(
            failure_records, current_start, generated_at
        )
        if candidates:
            try:
                (
                    condition_evidence,
                    request_context_entries,
                    condition_warnings,
                    request_context_complete,
                ) = await _load_client_error_evidence(
                    environment,
                    candidates,
                    previous_start,
                    generated_at,
                    query_limit - used_entries,
                )
            except HTTPException as exc:
                condition_warnings.append(
                    f"High-volume 4xx error classification evidence is unavailable: {exc.detail}"
                )
                condition_evidence = {
                    api_id: {
                        "complete": False,
                        "abnormalRequestIds": set(),
                        "expectedRequestIds": set(),
                        "unknownRequestIds": {
                            record.get("requestId") or ""
                            for record in records
                        },
                    }
                    for api_id, records in candidates.items()
                }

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
        "warnings": list(dict.fromkeys(warnings + condition_warnings)),
        "failures": failure_records,
        "successes": success_records,
        "conditionEvidence": condition_evidence,
        "requestContextEntries": request_context_entries,
        "requestContextComplete": request_context_complete,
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
        users_complete = (
            analysis["dataStatus"] == "AVAILABLE"
            and all(record["userId"] is not None for record in current)
        )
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
        timestamps = sorted(_parse_timestamp(r["timestamp"]) for r in current)
        first_seen = timestamps[0].isoformat() if timestamps else None
        last_seen = timestamps[-1].isoformat() if timestamps else None
        observed_duration = (
            int((timestamps[-1] - timestamps[0]).total_seconds())
            if len(timestamps) > 1 else 0
        )
        api_id = _api_identity(api_method, endpoint)
        api_condition_evidence = analysis.get("conditionEvidence", {}).get(api_id, {})
        groups.append({
            "apiId": api_id,
            "method": api_method,
            "endpoint": endpoint,
            "condition": _condition(
                current, previous, successes_current, affected_users,
                len(user_ids), total_requests, api_id,
                analysis.get("conditionEvidence", {}),
                analysis["dataStatus"],
            ),
            "trend": trend["direction"],
            "totalRequests": total_requests,
            "failedRequests": len(current),
            "failureRate": failure_rate,
            "failureRateAvailable": failure_rate is not None,
            "affectedUsers": affected_users,
            "observedAffectedUsers": len(user_ids),
            "affectedUsersComplete": users_complete,
            "conditionEvidenceComplete": (
                analysis["dataStatus"] == "AVAILABLE"
                and (
                    len([
                        record for record in current
                        if 400 <= record["status"] < 500
                    ]) < BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES
                    or bool(api_condition_evidence.get("complete"))
                )
            ),
            "uniqueRequestIds": (
                len({r["requestId"] for r in current})
                if analysis["dataStatus"] == "AVAILABLE"
                and all(r["requestId"] for r in current) else None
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
            "observedAffectedUsers": None,
            "affectedUsersComplete": False,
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
    summary_user_ids = {
        record["userId"] for record in selected_records if record["userId"]
    }
    summary = {
        "totalApis": len(groups) if exact else None,
        "failedRequests": sum(group["failedRequests"] for group in groups) if exact else None,
        "affectedUsers": (
            len(summary_user_ids)
            if exact and summary_users_complete else None
        ),
        "observedAffectedUsers": len(summary_user_ids),
        "affectedUsersComplete": exact and summary_users_complete,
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
