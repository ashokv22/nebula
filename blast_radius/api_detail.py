import asyncio
import hashlib
import hmac
import math
import re
import time
from collections import Counter, defaultdict
from datetime import timedelta

from fastapi import HTTPException

from blast_radius import service
from blast_radius.api_failures import (
    _api_identity,
    _build_api_groups,
    _cached_watchlist,
    _in_window,
)
from core.config import (
    BLAST_RADIUS_CACHE_TTL_SECONDS,
    BLAST_RADIUS_QUERY_LIMIT,
    BLAST_RADIUS_USER_HASH_KEY,
    selector_for_blast_radius_environment,
)
from core.security import redact_analysis_text
from lens.parser import parse_request_fields

MAX_CORRELATED_REQUEST_IDS = (
    service.REQUEST_ID_BATCH_SIZE * service.MAX_REQUEST_ID_BATCHES
)
MAX_RELATED_APIS = 20
MAX_FINGERPRINTS = 100
MAX_RELATION_EVIDENCE = 100
MAX_GRAPH_NODES = 100
MAX_GRAPH_EDGES = 200
MAX_LOG_MESSAGE_CHARS = 1000
UPSTREAM_FIELD = re.compile(
    r"(?i)\bupstream\s*[:=]\s*([a-z0-9][a-z0-9._-]{1,80})"
)
CORRELATION_FIELD = re.compile(
    r"(?i)\b(?:correlation[_-]?id|trace[_-]?id)\s*[:=]\s*([a-z0-9._-]{4,128})"
)
TIMELINE_INTERVALS = {
    "15m": 60,
    "30m": 120,
    "1h": 300,
    "6h": 900,
    "24h": 3600,
}

_correlation_cache: dict[tuple[str, str, str], tuple[float, dict]] = {}
_correlation_locks: dict[tuple[str, str, str], asyncio.Lock] = {}


def _unique(values: list[str]) -> list[str]:
    return sorted(set(values), key=str.casefold)


def _record_api_id(record: dict) -> str:
    return _api_identity(record["method"], record["endpoint"])


def _context_key(analysis: dict) -> tuple[str, str, str]:
    return (
        analysis["environment"],
        analysis["window"],
        analysis["generatedAt"].isoformat(),
    )


async def _load_correlation_context(analysis: dict) -> dict:
    warnings = list(analysis["warnings"])
    request_ids = sorted({
        record["requestId"]
        for record in analysis["failures"]
        if record.get("requestId")
    })
    failed_request_count = len(analysis["failures"])
    if any(not record.get("requestId") for record in analysis["failures"]):
        warnings.append(
            "Some failed requests have no request ID; their logs and relationships cannot be correlated."
        )

    if len(request_ids) > MAX_CORRELATED_REQUEST_IDS:
        request_ids = request_ids[:MAX_CORRELATED_REQUEST_IDS]
        warnings.append(
            f"Request correlation was capped at {MAX_CORRELATED_REQUEST_IDS} IDs."
        )

    entries = list(analysis.get("requestContextEntries", []))
    preloaded_request_ids = {
        entry.get("request_id") for entry in entries if entry.get("request_id")
    }
    request_ids_to_fetch = [
        request_id for request_id in request_ids
        if request_id not in preloaded_request_ids
    ]
    if request_ids_to_fetch:
        batches = service._batches(request_ids_to_fetch, service.REQUEST_ID_BATCH_SIZE)
        remaining = max(0, BLAST_RADIUS_QUERY_LIMIT - len(entries))
        query_count = min(
            len(batches),
            service.MAX_REQUEST_ID_BATCHES,
            remaining,
        )
        if query_count < len(batches):
            warnings.append("Request correlation query batches were capped.")
        batches = batches[:query_count]
        selector = selector_for_blast_radius_environment(analysis["environment"])
        start = analysis["previousStart"]
        end = analysis["generatedAt"]
        entry_limit = BLAST_RADIUS_QUERY_LIMIT
        remaining = max(0, entry_limit - len(entries))
        if not remaining:
            warnings.append(
                "No remaining evidence budget was available for request-context lookup."
            )

        for index, batch in enumerate(batches):
            batches_left = len(batches) - index
            per_batch_limit = max(1, remaining // batches_left)
            additions = await service._query_window(
                service._request_context_query(selector, batch),
                start,
                end,
                per_batch_limit,
            )
            truncated, query_limit_reached = service._merge_entries(
                entries, additions, entry_limit, per_batch_limit
            )
            remaining = max(0, entry_limit - len(entries))
            if truncated or query_limit_reached:
                warnings.append("Request-context evidence reached the Loki result limit.")
            if remaining == 0 and index + 1 < len(batches):
                warnings.append("Remaining request-context batches could not be queried within the evidence limit.")
                break

    returned_request_ids = {
        entry.get("request_id") for entry in entries if entry.get("request_id")
    }
    missing_request_ids = set(request_ids) - returned_request_ids
    if missing_request_ids:
        warnings.append(
            f"Correlated log evidence was unavailable for {len(missing_request_ids)} failed request IDs."
        )
    if failed_request_count and not request_ids:
        warnings.append("No request IDs were available for detailed log correlation.")

    warnings = list(dict.fromkeys(warnings))
    data_status = (
        "AVAILABLE"
        if analysis["dataStatus"] == "AVAILABLE" and not warnings
        else "PARTIAL"
    )
    return {
        "dataStatus": data_status,
        "entries": entries,
        "requestIds": request_ids,
        "warnings": warnings,
    }


async def _cached_correlation_context(analysis: dict) -> dict:
    key = _context_key(analysis)
    now = time.monotonic()
    cached = _correlation_cache.get(key)
    if cached and now - cached[0] < BLAST_RADIUS_CACHE_TTL_SECONDS:
        return cached[1]
    lock = _correlation_locks.setdefault(key, asyncio.Lock())
    async with lock:
        now = time.monotonic()
        cached = _correlation_cache.get(key)
        if cached and now - cached[0] < BLAST_RADIUS_CACHE_TTL_SECONDS:
            return cached[1]
        result = await _load_correlation_context(analysis)
        _correlation_cache[key] = (time.monotonic(), result)
        expired = [
            cache_key
            for cache_key, (cached_at, _) in _correlation_cache.items()
            if time.monotonic() - cached_at >= BLAST_RADIUS_CACHE_TTL_SECONDS
        ]
        for cache_key in expired:
            _correlation_cache.pop(cache_key, None)
        return result


async def _detail_bundle(api_id: str, environment: str, window: str) -> dict:
    analysis = await _cached_watchlist(environment, window)
    if analysis["dataStatus"] in {"NO_DATA", "UNAVAILABLE"}:
        raise HTTPException(
            status_code=503,
            detail="API failure data is unavailable for the selected environment and window",
        )

    groups = _build_api_groups(analysis, None, None)
    api = next((group for group in groups if group["apiId"] == api_id), None)
    if api is None:
        if analysis["dataStatus"] == "PARTIAL":
            raise HTTPException(
                status_code=503,
                detail="API failure data is partial; the API may be absent from the returned evidence",
            )
        raise HTTPException(status_code=404, detail="API failure group not found")

    try:
        context = await _cached_correlation_context(analysis)
    except HTTPException as exc:
        raise HTTPException(
            status_code=503,
            detail=f"API correlation evidence is unavailable: {exc.detail}",
        ) from exc

    failure_records = analysis["failures"]
    record_by_request_id = {
        record["requestId"]: record
        for record in failure_records
        if record.get("requestId")
    }
    records_by_api: dict[str, list[dict]] = defaultdict(list)
    for record in failure_records:
        records_by_api[_record_api_id(record)].append(record)

    entries_by_request_id: dict[str, list[dict]] = defaultdict(list)
    for entry in context["entries"]:
        request_id = entry.get("request_id")
        if request_id in record_by_request_id:
            entries_by_request_id[request_id].append(entry)

    fingerprint_facts, fingerprint_by_entry = _fingerprint_facts(
        entries_by_request_id, record_by_request_id
    )
    integration_by_api, dependency_by_api = _dependency_facts(
        entries_by_request_id, record_by_request_id
    )
    correlation_ids_by_api = _correlation_facts(
        entries_by_request_id, record_by_request_id
    )
    observed_api_ids_by_request = _observed_request_apis(
        entries_by_request_id, record_by_request_id, groups
    )
    related = _related_api_groups(
        groups,
        api_id,
        fingerprint_facts,
        integration_by_api,
        dependency_by_api,
        correlation_ids_by_api,
        observed_api_ids_by_request,
    )
    warnings = list(context["warnings"])
    related_truncated = len(related) > MAX_RELATED_APIS
    if related_truncated:
        warnings.append(f"Related API results were capped at {MAX_RELATED_APIS}.")
    related = related[:MAX_RELATED_APIS]
    return {
        "analysis": analysis,
        "context": context,
        "api": api,
        "groups": groups,
        "recordsByApi": records_by_api,
        "recordByRequestId": record_by_request_id,
        "entriesByRequestId": entries_by_request_id,
        "fingerprintFacts": fingerprint_facts,
        "fingerprintByEntry": fingerprint_by_entry,
        "integrationByApi": integration_by_api,
        "dependencyByApi": dependency_by_api,
        "observedApiIdsByRequest": observed_api_ids_by_request,
        "related": related,
        "relatedTruncated": related_truncated,
        "warnings": list(dict.fromkeys(warnings)),
    }


def _fingerprint_facts(
    entries_by_request_id: dict[str, list[dict]],
    record_by_request_id: dict[str, dict],
) -> tuple[dict[str, dict[str, dict]], dict[tuple, set[str]]]:
    facts: dict[str, dict[str, dict]] = defaultdict(dict)
    fingerprint_by_entry: dict[tuple, set[str]] = defaultdict(set)
    for request_id, entries in entries_by_request_id.items():
        record = record_by_request_id[request_id]
        api_id = _record_api_id(record)
        endpoint = record["endpoint"]
        integration = service._integration_for(entries)
        upstream = service._upstream_for(entries)
        for entry in entries:
            if entry.get("level") != "ERROR" and not entry.get("exception"):
                continue
            exception = entry.get("exception")
            category, _ = service._category(
                [entry], endpoint, integration, upstream
            )
            fingerprint = service._fingerprint(
                [entry],
                exception,
                category,
                integration,
                upstream,
                request_id,
                endpoint,
            )
            fingerprint_by_entry[service._entry_key(entry)].add(fingerprint)
            fact = facts[api_id].setdefault(
                fingerprint,
                {
                    "fingerprintId": fingerprint,
                    "exceptionTypes": set(),
                    "normalizedMessages": set(),
                    "errorCategory": category,
                    "statusCodes": set(),
                    "occurrenceEntries": set(),
                    "requestIds": set(),
                    "userIds": set(),
                    "missingUser": False,
                    "timestamps": [],
                    "upstreamDependencies": set(),
                },
            )
            if exception:
                fact["exceptionTypes"].add(exception)
            normalized_message = service._normalized_error_text(
                entry.get("message") or "", request_id
            )
            if normalized_message:
                fact["normalizedMessages"].add(normalized_message[:300])
            if record.get("status") is not None:
                fact["statusCodes"].add(record["status"])
            fact["occurrenceEntries"].add(service._entry_key(entry))
            fact["requestIds"].add(request_id)
            if record.get("userId"):
                fact["userIds"].add(record["userId"])
            else:
                fact["missingUser"] = True
            fact["timestamps"].append(
                service._parse_timestamp(entry["timestamp"]).isoformat()
            )
            explicit_upstream = {
                service._camel_label(service._safe_message(match.group(1)))
                for match in UPSTREAM_FIELD.finditer(entry.get("message") or "")
            }
            fact["upstreamDependencies"].update(explicit_upstream)
    return facts, fingerprint_by_entry


def _dependency_facts(
    entries_by_request_id: dict[str, list[dict]],
    record_by_request_id: dict[str, dict],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    integrations: dict[str, set[str]] = defaultdict(set)
    dependencies: dict[str, set[str]] = defaultdict(set)
    for request_id, entries in entries_by_request_id.items():
        api_id = _record_api_id(record_by_request_id[request_id])
        for entry in entries:
            integration = service._integration_for([entry])
            if integration:
                integrations[api_id].add(integration)
            dependencies[api_id].update(
                service._camel_label(service._safe_message(match.group(1)))
                for match in UPSTREAM_FIELD.finditer(entry.get("message") or "")
            )
    return integrations, dependencies


def _correlation_facts(
    entries_by_request_id: dict[str, list[dict]],
    record_by_request_id: dict[str, dict],
) -> dict[str, set[str]]:
    correlations: dict[str, set[str]] = defaultdict(set)
    for request_id, entries in entries_by_request_id.items():
        api_id = _record_api_id(record_by_request_id[request_id])
        for entry in entries:
            correlations[api_id].update(
                match.group(1).casefold()
                for match in CORRELATION_FIELD.finditer(entry.get("message") or "")
            )
    return correlations


def _safe_correlation_id(value: str) -> str:
    digest = hmac.new(
        BLAST_RADIUS_USER_HASH_KEY.encode("utf-8"),
        f"correlation:{value.casefold()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return "CORR-" + digest[:12].upper()


def _safe_request_id(value: str) -> str:
    digest = hmac.new(
        BLAST_RADIUS_USER_HASH_KEY.encode("utf-8"),
        f"request:{value.casefold()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return "REQ-" + digest[:12].upper()


def _observed_request_apis(
    entries_by_request_id: dict[str, list[dict]],
    record_by_request_id: dict[str, dict],
    groups: list[dict],
) -> dict[str, set[str]]:
    known_api_ids = {group["apiId"] for group in groups}
    request_apis: dict[str, set[str]] = defaultdict(set)
    for request_id, record in record_by_request_id.items():
        request_apis[request_id].add(_record_api_id(record))
    for request_id, entries in entries_by_request_id.items():
        for entry in entries:
            for marker in ("START", "END"):
                fields = parse_request_fields(entry, marker)
                if not fields or not fields.get("method") or not fields.get("uri"):
                    continue
                endpoint = service.normalize_endpoint(fields["uri"])
                if not endpoint:
                    continue
                api_id = _api_identity(fields["method"].upper(), endpoint)
                if api_id in known_api_ids:
                    request_apis[request_id].add(api_id)
    return request_apis


def _related_api_groups(
    groups: list[dict],
    selected_api_id: str,
    fingerprint_facts: dict[str, dict[str, dict]],
    integration_by_api: dict[str, set[str]],
    dependency_by_api: dict[str, set[str]],
    correlation_ids_by_api: dict[str, set[str]],
    request_apis_by_id: dict[str, set[str]],
) -> list[dict]:
    selected_fingerprints = set(fingerprint_facts.get(selected_api_id, {}))
    selected_integrations = {
        value.casefold()
        for value in integration_by_api.get(selected_api_id, set())
    }
    selected_dependencies = {
        value.casefold()
        for value in dependency_by_api.get(selected_api_id, set())
    }
    selected_request_ids = {
        request_id
        for request_id, api_ids in request_apis_by_id.items()
        if selected_api_id in api_ids
    }
    selected_correlations = correlation_ids_by_api.get(selected_api_id, set())
    results = []
    for group in groups:
        other_api_id = group["apiId"]
        if other_api_id == selected_api_id:
            continue
        shared_fingerprints = sorted(
            selected_fingerprints & set(fingerprint_facts.get(other_api_id, {}))
        )
        shared_dependencies = sorted(
            value
            for value in dependency_by_api.get(other_api_id, set())
            if value.casefold() in selected_dependencies
        )
        shared_integrations = sorted(
            value
            for value in integration_by_api.get(other_api_id, set())
            if value.casefold() in selected_integrations
        )
        shared_correlation_ids = sorted(
            _safe_correlation_id(value)
            for value in selected_correlations
            & correlation_ids_by_api.get(other_api_id, set())
        )
        shared_request_ids = sorted(
            _safe_request_id(request_id)
            for request_id in selected_request_ids
            if other_api_id in request_apis_by_id.get(request_id, set())
        )
        all_evidence = []
        all_evidence.extend(
            {"type": "UPSTREAM_DEPENDENCY", "value": value}
            for value in shared_dependencies
        )
        all_evidence.extend(
            {"type": "ERROR_FINGERPRINT", "value": value}
            for value in shared_fingerprints
        )
        all_evidence.extend(
            {"type": "CORRELATION_ID", "value": value}
            for value in shared_correlation_ids
        )
        all_evidence.extend(
            {"type": "REQUEST_ID", "value": value}
            for value in shared_request_ids
        )
        all_evidence.extend(
            {"type": "INTEGRATION", "value": value}
            for value in shared_integrations
        )
        if not all_evidence:
            continue
        relationships = []
        if shared_dependencies:
            relationships.append("SHARED_UPSTREAM_DEPENDENCY")
        if shared_fingerprints:
            relationships.append("SHARED_ERROR_FINGERPRINT")
        if shared_correlation_ids:
            relationships.append("SHARED_CORRELATION_ID")
        if shared_request_ids:
            relationships.append("SHARED_REQUEST_ID")
        if shared_integrations:
            relationships.append("SHARED_INTEGRATION")
        results.append({
            "apiId": other_api_id,
            "method": group["method"],
            "endpoint": group["endpoint"],
            "failedRequests": group["failedRequests"],
            "affectedUsers": group["affectedUsers"],
            "condition": group["condition"],
            "trend": group["trend"],
            "relationship": relationships[0],
            "confidence": "CONFIRMED",
            "sharedFingerprints": shared_fingerprints[:MAX_FINGERPRINTS],
            "sharedDependencies": shared_dependencies[:MAX_RELATION_EVIDENCE],
            "sharedIntegrations": shared_integrations[:MAX_RELATION_EVIDENCE],
            "sharedCorrelationIds": shared_correlation_ids[:MAX_RELATION_EVIDENCE],
            "sharedRequestIds": shared_request_ids[:MAX_RELATION_EVIDENCE],
            "relationships": relationships,
            "evidence": all_evidence[:MAX_RELATION_EVIDENCE],
            "evidenceTruncated": len(all_evidence) > MAX_RELATION_EVIDENCE
            or len(shared_fingerprints) > MAX_FINGERPRINTS
            or len(shared_dependencies) > MAX_RELATION_EVIDENCE
            or len(shared_integrations) > MAX_RELATION_EVIDENCE
            or len(shared_correlation_ids) > MAX_RELATION_EVIDENCE
            or len(shared_request_ids) > MAX_RELATION_EVIDENCE,
        })
    priority = {
        "SHARED_UPSTREAM_DEPENDENCY": 0,
        "SHARED_ERROR_FINGERPRINT": 1,
        "SHARED_CORRELATION_ID": 2,
        "SHARED_REQUEST_ID": 3,
        "SHARED_INTEGRATION": 4,
    }
    return sorted(
        results,
        key=lambda item: (
            priority[item["relationship"]],
            -item["failedRequests"],
            item["apiId"],
        ),
    )


def _fingerprint_responses(
    bundle: dict, api_ids: set[str]
) -> dict[str, list[dict]]:
    responses: dict[str, list[dict]] = {}
    for api_id in api_ids:
        fingerprints = []
        for fact in bundle["fingerprintFacts"].get(api_id, {}).values():
            timestamps = sorted(fact["timestamps"])
            fingerprints.append({
                "fingerprintId": fact["fingerprintId"],
                "exceptionTypes": sorted(fact["exceptionTypes"]),
                "normalizedMessage": (
                    sorted(fact["normalizedMessages"])[0]
                    if fact["normalizedMessages"] else ""
                ),
                "errorCategory": fact["errorCategory"],
                "statusCodes": sorted(fact["statusCodes"]),
                "occurrenceCount": len(fact["occurrenceEntries"]),
                "failedRequests": len(fact["requestIds"]),
                "affectedUsers": (
                    len(fact["userIds"])
                    if bundle["context"]["dataStatus"] == "AVAILABLE"
                    and not fact["missingUser"] else None
                ),
                "observedAffectedUsers": len(fact["userIds"]),
                "affectedUsersComplete": (
                    bundle["context"]["dataStatus"] == "AVAILABLE"
                    and not fact["missingUser"]
                ),
                "evidenceComplete": bundle["context"]["dataStatus"] == "AVAILABLE",
                "firstObserved": timestamps[0],
                "lastObserved": timestamps[-1],
                "upstreamDependencies": sorted(fact["upstreamDependencies"]),
            })
        fingerprints.sort(
            key=lambda item: (-item["occurrenceCount"], item["fingerprintId"])
        )
        responses[api_id] = fingerprints[:MAX_FINGERPRINTS]
    return responses


def _status_distribution(records: list[dict]) -> list[dict]:
    counts = Counter(record["status"] for record in records)
    total = sum(counts.values())
    return [
        {
            "status": status,
            "count": count,
            "percentage": round(count / total * 100, 2) if total else 0.0,
        }
        for status, count in sorted(counts.items())
    ]


def _timeline_records(
    records: list[dict],
    start,
    end,
    interval_seconds: int,
) -> dict[int, list[dict]]:
    buckets: dict[int, list[dict]] = defaultdict(list)
    bucket_count = max(
        1, math.ceil((end - start).total_seconds() / interval_seconds)
    )
    for record in records:
        timestamp = service._parse_timestamp(record["timestamp"])
        if not start <= timestamp <= end:
            continue
        index = min(
            max(0, int((timestamp - start).total_seconds() // interval_seconds)),
            bucket_count - 1,
        )
        buckets[index].append(record)
    return buckets


def _failure_timeline(bundle: dict) -> dict:
    analysis = bundle["analysis"]
    api = bundle["api"]
    api_id = api["apiId"]
    current_failures = [
        record
        for record in bundle["recordsByApi"].get(api_id, [])
        if _in_window(record, analysis["currentStart"], analysis["generatedAt"])
    ]
    current_successes = [
        record for record in analysis["successes"]
        if _record_api_id(record) == api_id
        and _in_window(record, analysis["currentStart"], analysis["generatedAt"])
    ]
    interval = TIMELINE_INTERVALS[analysis["window"]]
    failed_buckets = _timeline_records(
        current_failures, analysis["currentStart"], analysis["generatedAt"], interval
    )
    success_buckets = _timeline_records(
        current_successes, analysis["currentStart"], analysis["generatedAt"], interval
    )
    bucket_count = max(
        1,
        math.ceil(
            (analysis["generatedAt"] - analysis["currentStart"]).total_seconds()
            / interval
        ),
    )
    buckets = []
    for index in range(bucket_count):
        failures = failed_buckets.get(index, [])
        successes = success_buckets.get(index, [])
        observed = bool(failures or successes)
        failure_ids_complete = all(item.get("requestId") for item in failures)
        success_ids_complete = all(item.get("requestId") for item in successes)
        failure_counts_complete = (
            analysis["dataStatus"] == "AVAILABLE" and failure_ids_complete
        )
        success_counts_complete = (
            analysis["dataStatus"] == "AVAILABLE" and success_ids_complete
        )
        is_exact = (
            failure_counts_complete and success_counts_complete
        )
        buckets.append({
            "timestamp": (
                analysis["currentStart"] + timedelta(seconds=index * interval)
            ).isoformat(),
            "failedRequests": (
                len(failures) if failure_counts_complete or observed else None
            ),
            "clientErrorCount": (
                sum(item["status"] < 500 for item in failures)
                if failure_counts_complete or observed else None
            ),
            "serverErrorCount": (
                sum(item["status"] >= 500 for item in failures)
                if failure_counts_complete or observed else None
            ),
            "successfulRequests": (
                len(successes)
                if success_counts_complete else (
                    len(successes) if observed and successes else None
                )
            ),
            "isObserved": observed,
            "isExact": is_exact,
        })
    timeline_complete = (
        analysis["dataStatus"] == "AVAILABLE"
        and all(
            record.get("requestId")
            for record in current_failures + current_successes
        )
    )
    return {
        "bucketIntervalSeconds": interval,
        "isComplete": timeline_complete,
        "buckets": buckets,
    }


def _impact(bundle: dict, related: list[dict]) -> dict:
    analysis = bundle["analysis"]
    api_ids = {bundle["api"]["apiId"], *(item["apiId"] for item in related)}
    records = [
        record
        for api_id in api_ids
        for record in bundle["recordsByApi"].get(api_id, [])
        if _in_window(record, analysis["currentStart"], analysis["generatedAt"])
    ]
    is_complete = (
        bundle["context"]["dataStatus"] == "AVAILABLE"
        and not bundle["relatedTruncated"]
    )
    request_ids_complete = all(record.get("requestId") for record in records)
    users_complete = all(record.get("userId") for record in records)
    unique_request_count = (
        len({record["requestId"] for record in records})
        if is_complete and request_ids_complete else None
    )
    unique_user_count = (
        len({record["userId"] for record in records})
        if is_complete and users_complete else None
    )
    observed_user_count = len({
        record["userId"] for record in records if record.get("userId")
    })
    fingerprint_count = len({
        fingerprint
        for api_id in api_ids
        for fingerprint in bundle["fingerprintFacts"].get(api_id, {})
    }) if is_complete else None
    dependencies = sorted({
        dependency
        for api_id in api_ids
        for dependency in bundle["dependencyByApi"].get(api_id, set())
    })
    confirmed_apis = len(api_ids)
    confirmed_impact = {
        "affectedApis": confirmed_apis if is_complete else None,
        "uniqueFailedRequests": unique_request_count,
        "uniqueAffectedUsers": unique_user_count,
        "observedAffectedUsers": observed_user_count,
        "affectedUsersComplete": is_complete and users_complete,
    }
    suspected_impact = {
        "affectedApis": 0 if is_complete else None,
        "uniqueFailedRequests": 0 if is_complete else None,
        "uniqueAffectedUsers": 0 if is_complete else None,
        "observedAffectedUsers": 0 if is_complete else None,
        "affectedUsersComplete": is_complete,
    }
    return {
        "directlyAffectedApiCount": 1,
        "confirmedRelatedApiCount": (
            len(related) if is_complete else None
        ),
        "suspectedRelatedApiCount": 0 if is_complete else None,
        "uniqueFailedRequests": unique_request_count,
        "uniqueAffectedUsers": unique_user_count,
        "observedAffectedUsers": observed_user_count,
        "affectedUsersComplete": is_complete and users_complete,
        "distinctErrorFingerprints": fingerprint_count,
        "identifiedUpstreamDependencies": dependencies,
        "confirmedImpact": confirmed_impact,
        "suspectedImpact": suspected_impact,
        "isComplete": is_complete and request_ids_complete and users_complete,
    }


def _stable_node_id(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.casefold().encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _build_graph(bundle: dict, status_distribution: list[dict], fingerprints: list[dict]) -> dict:
    api = bundle["api"]
    related = bundle["related"]
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}

    def add_node(node: dict) -> str:
        nodes.setdefault(node["id"], node)
        return node["id"]

    def add_edge(
        source: str,
        target: str,
        relationship: str,
        evidence: list[dict],
        confidence: str = "CONFIRMED",
    ) -> None:
        key = (source, target, relationship)
        edge = edges.setdefault(
            key,
            {
                "id": _stable_node_id("EDGE", "|".join(key)),
                "source": source,
                "target": target,
                "relationship": relationship,
                "confidence": confidence,
                "evidence": [],
            },
        )
        known = {(item["type"], item["value"]) for item in edge["evidence"]}
        edge["evidence"].extend(
            item for item in evidence
            if (item["type"], item["value"]) not in known
        )

    root_id = api["apiId"]
    add_node({
        "id": root_id,
        "type": "API",
        "label": f'{api["method"]} {api["endpoint"]}',
        "condition": api["condition"],
        "trend": api["trend"],
        "failedRequests": api["failedRequests"],
        "affectedUsers": api["affectedUsers"],
        "metadata": {"apiId": root_id, "method": api["method"], "endpoint": api["endpoint"]},
    })

    for item in related:
        related_node_id = "RELATED-" + item["apiId"]
        add_node({
            "id": related_node_id,
            "type": "RELATED_API",
            "label": f'{item["method"]} {item["endpoint"]}',
            "condition": item["condition"],
            "trend": item["trend"],
            "failedRequests": item["failedRequests"],
            "affectedUsers": item["affectedUsers"],
            "metadata": {
                "apiId": item["apiId"],
                "method": item["method"],
                "endpoint": item["endpoint"],
            },
        })
        evidence = [
            {"type": item["type"], "value": item["value"]}
            for item in item["evidence"]
        ]
        add_edge(
            root_id,
            related_node_id,
            item["relationship"],
            evidence,
            item["confidence"],
        )

    for row in status_distribution:
        status = row["status"]
        node_id = f"HTTP-{status}"
        add_node({
            "id": node_id,
            "type": "HTTP_STATUS",
            "label": f"HTTP {status}",
            "failedRequests": row["count"],
            "metadata": {"status": status},
        })
        add_edge(
            root_id,
            node_id,
            "OBSERVED_HTTP_STATUS",
            [{"type": "HTTP_STATUS", "value": str(status)}],
        )

    fingerprint_node_ids = {}
    for fingerprint in fingerprints:
        node_id = fingerprint["fingerprintId"]
        fingerprint_node_ids[node_id] = node_id
        add_node({
            "id": node_id,
            "type": "ERROR_SIGNATURE",
            "label": (
                fingerprint["exceptionTypes"][0].rsplit(".", 1)[-1][:80]
                if fingerprint["exceptionTypes"]
                else fingerprint["errorCategory"]
            ),
            "failedRequests": fingerprint["failedRequests"],
            "affectedUsers": fingerprint["affectedUsers"],
            "metadata": {
                "fingerprintId": node_id,
                "occurrenceCount": fingerprint["occurrenceCount"],
                "statusCodes": fingerprint["statusCodes"],
                "normalizedMessage": fingerprint["normalizedMessage"],
                "exceptionTypes": fingerprint["exceptionTypes"],
                "errorCategory": fingerprint["errorCategory"],
            },
        })
        add_edge(
            root_id,
            node_id,
            "OBSERVED_ERROR_SIGNATURE",
            [{"type": "ERROR_FINGERPRINT", "value": node_id}],
        )

    selected_dependencies = sorted(
        bundle["dependencyByApi"].get(root_id, set())
    )
    selected_integrations = sorted(
        bundle["integrationByApi"].get(root_id, set())
    )
    for dependency in selected_dependencies:
        node_id = _stable_node_id("UPSTREAM", dependency)
        add_node({
            "id": node_id,
            "type": "UPSTREAM_DEPENDENCY",
            "label": dependency,
            "metadata": {"dependency": dependency},
        })
        add_edge(
            root_id,
            node_id,
            "OBSERVED_DEPENDENCY",
            [{"type": "UPSTREAM_DEPENDENCY", "value": dependency}],
        )
    for integration in selected_integrations:
        node_id = _stable_node_id("INTEGRATION", integration)
        add_node({
            "id": node_id,
            "type": "INTEGRATION",
            "label": integration,
            "metadata": {"integration": integration},
        })
        add_edge(
            root_id,
            node_id,
            "OBSERVED_INTEGRATION",
            [{"type": "INTEGRATION", "value": integration}],
        )

    if api["observedAffectedUsers"] > 0:
        users_node_id = _stable_node_id("USER-GROUP", root_id)
        add_node({
            "id": users_node_id,
            "type": "USER_GROUP",
            "label": "Affected users",
            "affectedUsers": api["affectedUsers"],
            "metadata": {
                "apiId": root_id,
                "observedAffectedUsers": api["observedAffectedUsers"],
                "affectedUsersComplete": api["affectedUsersComplete"],
            },
        })
        add_edge(
            root_id,
            users_node_id,
            "OBSERVED_AFFECTED_USERS",
            [{
                "type": "AFFECTED_USERS",
                "value": str(api["observedAffectedUsers"]),
            }],
        )

    for item in related:
        related_node_id = "RELATED-" + item["apiId"]
        for fingerprint in item["sharedFingerprints"]:
            if fingerprint in fingerprint_node_ids:
                add_edge(
                    related_node_id,
                    fingerprint,
                    "SHARED_ERROR_FINGERPRINT",
                    [{"type": "ERROR_FINGERPRINT", "value": fingerprint}],
                )
        for dependency in item["sharedDependencies"]:
            dependency_id = _stable_node_id("UPSTREAM", dependency)
            add_node({
                "id": dependency_id,
                "type": "UPSTREAM_DEPENDENCY",
                "label": dependency,
                "metadata": {"dependency": dependency},
            })
            add_edge(
                related_node_id,
                dependency_id,
                "SHARED_UPSTREAM_DEPENDENCY",
                [{"type": "UPSTREAM_DEPENDENCY", "value": dependency}],
            )
        for integration in item["sharedIntegrations"]:
            integration_id = _stable_node_id("INTEGRATION", integration)
            add_node({
                "id": integration_id,
                "type": "INTEGRATION",
                "label": integration,
                "metadata": {"integration": integration},
            })
            add_edge(
                related_node_id,
                integration_id,
                "SHARED_INTEGRATION",
                [{"type": "INTEGRATION", "value": integration}],
            )

    node_order = [root_id] + sorted(node_id for node_id in nodes if node_id != root_id)
    included_node_ids = set(node_order[:MAX_GRAPH_NODES])
    omitted_nodes = max(0, len(nodes) - len(included_node_ids))
    candidate_edges = sorted(
        edges.values(),
        key=lambda edge: (edge["source"], edge["target"], edge["relationship"]),
    )
    eligible_edges = [
        edge for edge in candidate_edges
        if edge["source"] in included_node_ids and edge["target"] in included_node_ids
    ]
    selected_edges = eligible_edges[:MAX_GRAPH_EDGES]
    omitted_edges = len(candidate_edges) - len(selected_edges)
    return {
        "rootNodeId": root_id,
        "nodes": [nodes[node_id] for node_id in node_order[:MAX_GRAPH_NODES]],
        "edges": selected_edges,
        "omittedNodes": omitted_nodes,
        "omittedEdges": omitted_edges,
        "truncated": bool(omitted_nodes or omitted_edges),
    }


def _detail_response(bundle: dict) -> dict:
    analysis = bundle["analysis"]
    api = bundle["api"]
    current_records = [
        record
        for record in bundle["recordsByApi"].get(api["apiId"], [])
        if _in_window(record, analysis["currentStart"], analysis["generatedAt"])
    ]
    status_distribution = _status_distribution(current_records)
    relevant_api_ids = {
        api["apiId"], *(item["apiId"] for item in bundle["related"])
    }
    fingerprints_by_api = _fingerprint_responses(bundle, relevant_api_ids)
    fingerprints = fingerprints_by_api.get(api["apiId"], [])
    fingerprints_truncated = (
        len(bundle["fingerprintFacts"].get(api["apiId"], {})) > MAX_FINGERPRINTS
    )
    relation_evidence_truncated = any(
        item["evidenceTruncated"] for item in bundle["related"]
    )
    if fingerprints_truncated:
        bundle["warnings"].append(
            f"Fingerprint results were capped at {MAX_FINGERPRINTS}."
        )
    if relation_evidence_truncated:
        bundle["warnings"].append(
            f"Related API evidence was capped at {MAX_RELATION_EVIDENCE} items per API."
        )
    if not fingerprints:
        bundle["warnings"].append(
            "No correlated ERROR or exception log entries were available for fingerprint analysis."
        )
    related = bundle["related"]
    if not bundle["dependencyByApi"].get(api["apiId"]):
        bundle["warnings"].append(
            "No explicit upstream dependency was present in correlated request logs."
        )
    graph = _build_graph(bundle, status_distribution, fingerprints)
    if graph["truncated"]:
        bundle["warnings"].append("Graph node or edge limits were reached.")
    context_status = bundle["context"]["dataStatus"]
    if graph["truncated"] or bundle["relatedTruncated"]:
        context_status = "PARTIAL"
    impact = _impact(bundle, related)
    timeline = _failure_timeline(bundle)
    if context_status != "AVAILABLE" or fingerprints_truncated or relation_evidence_truncated:
        context_status = "PARTIAL"
        impact["isComplete"] = False
    return {
        "environment": analysis["environment"],
        "window": analysis["window"],
        "generatedAt": analysis["generatedAt"].isoformat(),
        "dataStatus": context_status,
        "api": api,
        "statusDistribution": status_distribution,
        "statusDistributionComplete": analysis["dataStatus"] == "AVAILABLE",
        "fingerprints": fingerprints,
        "fingerprintsTruncated": fingerprints_truncated,
        "timeline": timeline,
        "relatedApis": related,
        "relatedApisTruncated": bundle["relatedTruncated"],
        "impact": impact,
        "graph": graph,
        "warnings": list(dict.fromkeys(bundle["warnings"])),
    }


async def api_failure_detail(api_id: str, environment: str, window: str) -> dict:
    return _detail_response(await _detail_bundle(api_id, environment, window))


def _log_entry_for_request(
    entry: dict,
    record: dict,
    fingerprint_by_entry: dict[tuple, set[str]],
) -> dict:
    fields = None
    for marker in ("END", "START"):
        fields = parse_request_fields(entry, marker)
        if fields:
            break
    message = service._safe_message(entry.get("message") or "")
    message = service._normalized_error_text(
        redact_analysis_text(message), entry.get("request_id")
    )[:MAX_LOG_MESSAGE_CHARS]
    return {
        "timestamp": service._parse_timestamp(entry["timestamp"]).isoformat(),
        "level": entry.get("level"),
        "requestId": (
            _safe_request_id(entry["request_id"])
            if entry.get("request_id") else None
        ),
        "method": record.get("method") or (fields or {}).get("method"),
        "endpoint": record.get("endpoint") or service.normalize_endpoint(
            (fields or {}).get("uri")
        ),
        "status": record.get("status"),
        "exceptionType": entry.get("exception"),
        "fingerprint": sorted(fingerprint_by_entry.get(service._entry_key(entry), set()))[0]
        if fingerprint_by_entry.get(service._entry_key(entry)) else None,
        "message": message,
    }


def _entry_matches_node(
    entry: dict,
    log_entry: dict,
    node: dict,
    fingerprint_by_entry: dict[tuple, set[str]],
) -> bool:
    node_type = node["type"]
    metadata = node.get("metadata") or {}
    if node_type in {"API", "RELATED_API", "USER_GROUP"}:
        return True
    if node_type == "HTTP_STATUS":
        return log_entry["status"] == metadata.get("status")
    if node_type == "ERROR_SIGNATURE":
        return metadata.get("fingerprintId") in fingerprint_by_entry.get(
            service._entry_key(entry), set()
        )
    if node_type == "UPSTREAM_DEPENDENCY":
        values = {
            service._camel_label(service._safe_message(match.group(1)))
            for match in UPSTREAM_FIELD.finditer(entry.get("message") or "")
        }
        return metadata.get("dependency") in values
    if node_type == "INTEGRATION":
        integration = service._integration_for([entry])
        return bool(integration and metadata.get("integration") == integration)
    return False


async def api_failure_logs(
    api_id: str,
    environment: str,
    window: str,
    fingerprint: str | None,
    status: int | None,
    node_id: str | None,
    offset: int,
    limit: int,
) -> dict:
    bundle = await _detail_bundle(api_id, environment, window)
    response = _detail_response(bundle)
    selected_request_ids = {
        record["requestId"]
        for record in bundle["recordsByApi"].get(api_id, [])
        if record.get("requestId")
    }
    node = None
    if node_id:
        node = next(
            (item for item in response["graph"]["nodes"] if item["id"] == node_id),
            None,
        )
        if node is None:
            raise HTTPException(status_code=400, detail="nodeId does not belong to this API graph")
        if node["type"] == "RELATED_API":
            related_api_id = node["metadata"]["apiId"]
            selected_request_ids = {
                record["requestId"]
                for record in bundle["recordsByApi"].get(related_api_id, [])
                if record.get("requestId")
            }

    entries = []
    for request_id in selected_request_ids:
        record = bundle["recordByRequestId"].get(request_id)
        if not record:
            continue
        for entry in bundle["entriesByRequestId"].get(request_id, []):
            log_entry = _log_entry_for_request(
                entry, record, bundle["fingerprintByEntry"]
            )
            if fingerprint and log_entry["fingerprint"] != fingerprint:
                continue
            if status is not None and log_entry["status"] != status:
                continue
            if node and not _entry_matches_node(
                entry,
                log_entry,
                node,
                bundle["fingerprintByEntry"],
            ):
                continue
            entries.append(log_entry)
    entries.sort(key=lambda item: item["timestamp"])
    exact = bundle["context"]["dataStatus"] == "AVAILABLE"
    return {
        "apiId": api_id,
        "environment": environment,
        "window": window,
        "offset": offset,
        "limit": limit,
        "totalEntries": len(entries) if exact else None,
        "returnedEntries": len(entries[offset:offset + limit]),
        "isExact": exact,
        "dataStatus": bundle["context"]["dataStatus"],
        "entries": entries[offset:offset + limit],
        "warnings": bundle["warnings"],
    }


async def api_failure_users(
    api_id: str,
    environment: str,
    window: str,
    offset: int,
    limit: int,
) -> dict:
    analysis = await _cached_watchlist(environment, window)
    if analysis["dataStatus"] in {"NO_DATA", "UNAVAILABLE"}:
        raise HTTPException(status_code=503, detail="API failure data is unavailable")
    groups = _build_api_groups(analysis, None, None)
    api = next((group for group in groups if group["apiId"] == api_id), None)
    if api is None:
        if analysis["dataStatus"] == "PARTIAL":
            raise HTTPException(
                status_code=503,
                detail="API failure data is partial; the API may be absent from the returned evidence",
            )
        raise HTTPException(status_code=404, detail="API failure group not found")

    current_records = [
        record
        for record in analysis["failures"]
        if _record_api_id(record) == api_id
        and _in_window(record, analysis["currentStart"], analysis["generatedAt"])
    ]
    by_user: dict[str, list[dict]] = defaultdict(list)
    missing_user = False
    for record in current_records:
        if record.get("userId"):
            by_user[record["userId"]].append(record)
        else:
            missing_user = True

    users = []
    for user_id, records in by_user.items():
        records.sort(key=lambda record: record["timestamp"])
        users.append({
            "userId": user_id,
            "failedRequests": len(records),
            "statusDistribution": dict(sorted(Counter(
                str(record["status"]) for record in records
            ).items())),
            "firstFailure": records[0]["timestamp"],
            "lastFailure": records[-1]["timestamp"],
            "requestIds": sorted({
                _safe_request_id(record["requestId"])
                for record in records
                if record.get("requestId")
            }),
        })
    users.sort(key=lambda user: (-user["failedRequests"], user["userId"]))
    exact = analysis["dataStatus"] == "AVAILABLE" and not missing_user
    warnings = list(analysis["warnings"])
    if missing_user:
        warnings.append("Affected-user identity was missing for one or more failed requests.")
    return {
        "apiId": api_id,
        "environment": environment,
        "window": window,
        "dataStatus": analysis["dataStatus"],
        "offset": offset,
        "limit": limit,
        "totalUsers": len(users) if exact else None,
        "isExact": exact,
        "users": users[offset:offset + limit],
        "warnings": list(dict.fromkeys(warnings)),
    }
