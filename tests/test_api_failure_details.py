import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from blast_radius import api_detail, api_failures
from blast_radius.router import (
    blast_radius_api_failure_detail,
    blast_radius_api_failure_logs,
    blast_radius_api_failure_users,
)
from lens.parser import parse_entry
from main import app


def make_entry(timestamp, request_id, user, level, message, logger="example.Api"):
    parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    ns = str(int(parsed_timestamp.timestamp() * 1_000_000_000))
    line_timestamp = parsed_timestamp.astimezone(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S.%f"
    )[:-3]
    return parse_entry(
        ns,
        f"{line_timestamp} [worker-1] {level} [{request_id or ''},{user or ''}] "
        f"[123] --- {logger} : {message}",
    )


def marker(timestamp, request_id, user, method, endpoint, status):
    return make_entry(
        timestamp, request_id, user, "INFO",
        f"REQ END | method={method} | uri={endpoint} | status={status}",
    )


def as_record(entry, successful=False):
    records, invalid = api_failures._request_records([entry], successful)
    if invalid or len(records) != 1:
        raise AssertionError("Fixture request marker did not parse")
    return records[0]


def make_analysis(*, data_status="AVAILABLE", records=None, successes=None):
    now = datetime.now(timezone.utc)
    return {
        "environment": "dev",
        "window": "15m",
        "generatedAt": now,
        "currentStart": now - timedelta(minutes=15),
        "previousStart": now - timedelta(minutes=30),
        "comparisonSeconds": 900,
        "dataStatus": data_status,
        "warnings": ["fixture data is partial"] if data_status == "PARTIAL" else [],
        "failures": records or [],
        "successes": successes or [],
    }


def detail_fixture(*, data_status="AVAILABLE"):
    now = datetime.now(timezone.utc)
    time_a = (now - timedelta(minutes=3)).isoformat()
    time_b = (now - timedelta(minutes=2)).isoformat()
    time_c = (now - timedelta(minutes=1)).isoformat()
    entries = [
        marker(time_a, "root-1", "alice", "POST", "/api/submit/12345", 500),
        make_entry(
            time_a, "root-1", "alice", "ERROR",
            "com.example.TimeoutException: upstream=esign correlationId=flow-1234 timed out token=first-secret",
            "example.Service",
        ),
        make_entry(
            (now - timedelta(minutes=2, seconds=50)).isoformat(),
            "root-1", "alice", "ERROR",
            "com.example.TimeoutException: upstream=esign correlationId=flow-1234 timed out token=leak-me",
            "example.Service",
        ),
        make_entry(
            (now - timedelta(minutes=2, seconds=40)).isoformat(),
            "root-1", "alice", "ERROR",
            "com.example.ValidationException: validation rejected",
            "example.Service",
        ),
        marker(time_b, "root-2", "bob", "POST", "/api/submit/98765", 504),
        make_entry(
            time_b, "root-2", "bob", "ERROR",
            "com.example.TimeoutException: upstream=esign correlationId=flow-1234 timed out token=third-secret",
            "example.Service",
        ),
        marker(time_a, "related-1", "alice", "GET", "/api/status", 500),
        make_entry(
            time_a, "related-1", "alice", "ERROR",
            "com.example.TimeoutException: upstream=esign correlationId=flow-1234 timed out token=related-secret",
            "example.Service",
        ),
        marker(time_b, "related-2", "bob", "GET", "/api/health", 502),
        make_entry(
            time_b, "related-2", "bob", "ERROR",
            "com.example.TimeoutException: upstream=esign correlationId=flow-1234 timed out token=health-secret",
            "example.Service",
        ),
        marker(time_a, "unrelated-1", "alice", "GET", "/api/items", 500),
        make_entry(
            time_a, "unrelated-1", "alice", "ERROR",
            "com.example.DatabaseException: upstream=inventory failed",
            "example.Service",
        ),
        make_entry(
            time_c, "root-1", "alice", "INFO",
            "REQ START | method=GET | uri=/api/status",
        ),
    ]
    failure_entries = [
        entry for entry in entries
        if "REQ END" in entry["message"]
        and (fields := api_detail.parse_request_fields(entry, "END")) is not None
        and fields["status"] >= 400
    ]
    records = [as_record(entry) for entry in failure_entries]
    success_entry = marker(
        (now - timedelta(minutes=2)).isoformat(),
        "root-success", "alice", "POST", "/api/submit/12345", 200,
    )
    successes = [as_record(success_entry, successful=True)]
    analysis = make_analysis(
        data_status=data_status,
        records=records,
        successes=successes,
    )
    context = {
        "dataStatus": data_status,
        "entries": entries,
        "requestIds": [record["requestId"] for record in records],
        "warnings": ["fixture data is partial"] if data_status == "PARTIAL" else [],
    }
    api_id = api_failures._api_identity("POST", "/api/submit/:id")
    return analysis, context, api_id


class ApiFailureDetailTests(unittest.TestCase):
    def setUp(self):
        api_failures._watchlist_cache.clear()
        api_failures._watchlist_locks.clear()
        api_detail._correlation_cache.clear()
        api_detail._correlation_locks.clear()

    def _patch_bundle_sources(self, analysis, context):
        return (
            patch(
                "blast_radius.api_detail._cached_watchlist",
                new=AsyncMock(return_value=analysis),
            ),
            patch(
                "blast_radius.api_detail._cached_correlation_context",
                new=AsyncMock(return_value=context),
            ),
        )

    def test_detail_consistent_with_watchlist_and_correlates_only_evidence(self):
        analysis, context, api_id = detail_fixture()
        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            detail = asyncio.run(
                blast_radius_api_failure_detail(api_id, "dev", "15m")
            )
        self.assertEqual(detail["api"]["apiId"], api_id)
        self.assertEqual(detail["api"]["failedRequests"], 2)
        self.assertEqual(detail["api"]["failureRate"], 66.67)
        self.assertEqual(detail["statusDistribution"], [
            {"status": 500, "count": 1, "percentage": 50.0},
            {"status": 504, "count": 1, "percentage": 50.0},
        ])
        self.assertTrue(detail["statusDistributionComplete"])
        self.assertEqual(
            [item["exceptionTypes"] for item in detail["fingerprints"]],
            [
                ["com.example.TimeoutException"],
                ["com.example.ValidationException"],
            ],
        )
        timeout = next(
            item for item in detail["fingerprints"]
            if item["exceptionTypes"] == ["com.example.TimeoutException"]
        )
        self.assertEqual(timeout["occurrenceCount"], 3)
        self.assertEqual(timeout["failedRequests"], 2)
        self.assertEqual(timeout["affectedUsers"], 2)
        self.assertNotIn("leak-me", timeout["normalizedMessage"])
        self.assertEqual(len(detail["relatedApis"]), 2)
        related = next(
            item for item in detail["relatedApis"]
            if item["endpoint"] == "/api/status"
        )
        self.assertIn("SHARED_UPSTREAM_DEPENDENCY", related["relationships"])
        self.assertIn("SHARED_ERROR_FINGERPRINT", related["relationships"])
        self.assertIn("SHARED_CORRELATION_ID", related["relationships"])
        self.assertIn("SHARED_REQUEST_ID", related["relationships"])
        self.assertEqual(related["confidence"], "CONFIRMED")
        self.assertTrue(related["sharedCorrelationIds"][0].startswith("CORR-"))
        self.assertTrue(related["sharedRequestIds"][0].startswith("REQ-"))
        self.assertEqual(detail["impact"]["confirmedRelatedApiCount"], 2)
        self.assertEqual(detail["impact"]["uniqueFailedRequests"], 4)
        self.assertEqual(detail["impact"]["uniqueAffectedUsers"], 2)
        self.assertEqual(detail["impact"]["distinctErrorFingerprints"], 2)
        self.assertEqual(detail["impact"]["directlyAffectedApiCount"], 1)
        self.assertEqual(detail["impact"]["confirmedImpact"]["affectedApis"], 3)
        self.assertEqual(detail["impact"]["observedAffectedUsers"], 2)
        self.assertTrue(detail["impact"]["affectedUsersComplete"])
        self.assertEqual(detail["timeline"]["bucketIntervalSeconds"], 60)
        self.assertTrue(detail["timeline"]["isComplete"])
        self.assertEqual(detail["timeline"]["buckets"][0]["failedRequests"], 0)
        self.assertEqual(detail["timeline"]["buckets"][0]["successfulRequests"], 0)
        self.assertFalse(detail["timeline"]["buckets"][0]["isObserved"])
        self.assertEqual(
            sum(bucket["failedRequests"] for bucket in detail["timeline"]["buckets"]),
            detail["api"]["failedRequests"],
        )
        self.assertEqual(
            sum(bucket["successfulRequests"] for bucket in detail["timeline"]["buckets"]),
            detail["api"]["totalRequests"] - detail["api"]["failedRequests"],
        )
        node_ids = {node["id"] for node in detail["graph"]["nodes"]}
        self.assertIn(detail["graph"]["rootNodeId"], node_ids)
        self.assertTrue(all(
            edge["source"] in node_ids and edge["target"] in node_ids
            for edge in detail["graph"]["edges"]
        ))
        fingerprint_nodes = [
            node for node in detail["graph"]["nodes"]
            if node["type"] == "ERROR_SIGNATURE"
        ]
        self.assertEqual(
            len(fingerprint_nodes),
            len({node["id"] for node in fingerprint_nodes}),
        )
        self.assertTrue(all(
            node["label"] != node["metadata"]["normalizedMessage"]
            for node in fingerprint_nodes
        ))
        self.assertNotIn("/api/items", str(detail["relatedApis"]))

    def test_no_shared_evidence_returns_no_related_apis(self):
        analysis, context, api_id = detail_fixture()
        analysis["failures"] = [
            record for record in analysis["failures"]
            if record["endpoint"] == "/api/submit/:id"
        ]
        context["entries"] = [
            entry for entry in context["entries"]
            if entry.get("request_id") in {"root-1", "root-2"}
        ]
        context["requestIds"] = ["root-1", "root-2"]
        for entry in context["entries"]:
            entry["message"] = entry["message"].replace(
                "correlationId=flow-1234", "correlationId=root-flow"
            ).replace("upstream=esign", "upstream=submit-service")
        with (
            patch(
                "blast_radius.api_detail._cached_watchlist",
                new=AsyncMock(return_value=analysis),
            ),
            patch(
                "blast_radius.api_detail._cached_correlation_context",
                new=AsyncMock(return_value=context),
            ),
        ):
            detail = asyncio.run(
                api_detail.api_failure_detail(api_id, "dev", "15m")
            )
        self.assertEqual(detail["relatedApis"], [])
        self.assertEqual(detail["impact"]["confirmedRelatedApiCount"], 0)
        self.assertEqual(detail["impact"]["confirmedImpact"]["affectedApis"], 1)

    def test_missing_user_identity_preserves_observed_lower_bound(self):
        analysis, context, api_id = detail_fixture()
        missing_record = next(
            record for record in analysis["failures"]
            if record["requestId"] == "root-2"
        )
        missing_record["userId"] = None
        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            detail = asyncio.run(
                blast_radius_api_failure_detail(api_id, "dev", "15m")
            )
        self.assertIsNone(detail["api"]["affectedUsers"])
        self.assertEqual(detail["api"]["observedAffectedUsers"], 1)
        self.assertFalse(detail["api"]["affectedUsersComplete"])
        self.assertIsNone(detail["impact"]["uniqueAffectedUsers"])
        self.assertEqual(detail["impact"]["observedAffectedUsers"], 2)
        self.assertFalse(detail["impact"]["affectedUsersComplete"])

    def test_fingerprint_and_graph_responses_redact_runtime_identifiers(self):
        analysis, context, api_id = detail_fixture()
        replaced = False
        for index, entry in enumerate(context["entries"]):
            if entry.get("request_id") == "root-1" and entry.get("level") == "ERROR":
                context["entries"][index] = make_entry(
                    entry["timestamp"], "root-1", "alice", "ERROR",
                    "com.example.IncompleteLoanSubmissionException: user alice.smith "
                    "got a submission failure applicationId=APP-1042",
                    "example.Service",
                )
                replaced = True
                break
        self.assertTrue(replaced)
        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            detail = asyncio.run(
                blast_radius_api_failure_detail(api_id, "dev", "15m")
            )
        serialized = str(detail)
        self.assertNotIn("alice.smith", serialized)
        self.assertNotIn("APP-1042", serialized)
        fingerprint_nodes = [
            node for node in detail["graph"]["nodes"]
            if node["type"] == "ERROR_SIGNATURE"
        ]
        self.assertTrue(fingerprint_nodes)
        self.assertTrue(all(
            node["label"] not in node["metadata"].get("normalizedMessage", "")
            for node in fingerprint_nodes
        ))

    def test_partial_detail_and_missing_api_statuses(self):
        analysis, context, api_id = detail_fixture(data_status="PARTIAL")
        with (
            patch(
                "blast_radius.api_detail._cached_watchlist",
                new=AsyncMock(return_value=analysis),
            ),
            patch(
                "blast_radius.api_detail._cached_correlation_context",
                new=AsyncMock(return_value=context),
            ),
        ):
            detail = asyncio.run(
                api_detail.api_failure_detail(api_id, "dev", "15m")
            )
        self.assertEqual(detail["dataStatus"], "PARTIAL")
        self.assertFalse(detail["statusDistributionComplete"])
        self.assertFalse(detail["timeline"]["isComplete"])
        self.assertFalse(detail["impact"]["isComplete"])

        with patch(
            "blast_radius.api_detail._cached_watchlist",
            new=AsyncMock(return_value=analysis),
        ):
            with self.assertRaises(HTTPException) as raised:
                asyncio.run(
                    api_detail.api_failure_detail("API-MISSING", "dev", "15m")
                )
        self.assertEqual(raised.exception.status_code, 503)

        analysis["dataStatus"] = "AVAILABLE"
        with patch(
            "blast_radius.api_detail._cached_watchlist",
            new=AsyncMock(return_value=analysis),
        ):
            with self.assertRaises(HTTPException) as raised:
                asyncio.run(
                    api_detail.api_failure_detail("API-MISSING", "dev", "15m")
                )
        self.assertEqual(raised.exception.status_code, 404)

        analysis["dataStatus"] = "UNAVAILABLE"
        with patch(
            "blast_radius.api_detail._cached_watchlist",
            new=AsyncMock(return_value=analysis),
        ):
            with self.assertRaises(HTTPException) as raised:
                asyncio.run(api_detail.api_failure_detail(api_id, "dev", "15m"))
        self.assertEqual(raised.exception.status_code, 503)

    def test_loki_correlation_failure_maps_to_503(self):
        analysis, _, api_id = detail_fixture()
        with (
            patch(
                "blast_radius.api_detail._cached_watchlist",
                new=AsyncMock(return_value=analysis),
            ),
            patch(
                "blast_radius.api_detail._cached_correlation_context",
                new=AsyncMock(side_effect=HTTPException(502, "Loki error")),
            ),
        ):
            with self.assertRaises(HTTPException) as raised:
                asyncio.run(api_detail.api_failure_detail(api_id, "dev", "15m"))
        self.assertEqual(raised.exception.status_code, 503)

    def test_logs_filters_fingerprints_and_paginates_after_filtering(self):
        analysis, context, api_id = detail_fixture()
        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            detail = asyncio.run(api_detail.api_failure_detail(api_id, "dev", "15m"))
            fingerprint = next(
                item["fingerprintId"] for item in detail["fingerprints"]
                if item["exceptionTypes"] == ["com.example.TimeoutException"]
            )
            result = asyncio.run(
                blast_radius_api_failure_logs(
                    api_id, "dev", "15m", fingerprint, 500, None, 1, 1
                )
            )
        self.assertEqual(result["totalEntries"], 2)
        self.assertEqual(result["returnedEntries"], 1)
        self.assertEqual(result["entries"][0]["fingerprint"], fingerprint)

        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            result = asyncio.run(
                blast_radius_api_failure_logs(
                    api_id, "dev", "15m", fingerprint, None, None, 0, 1
                )
            )
        self.assertEqual(result["totalEntries"], 3)
        self.assertEqual(result["returnedEntries"], 1)
        self.assertEqual(result["entries"][0]["fingerprint"], fingerprint)
        self.assertTrue(result["entries"][0]["requestId"].startswith("REQ-"))
        self.assertNotEqual(result["entries"][0]["requestId"], "root-1")
        self.assertNotIn("leak-me", str(result))
        self.assertNotIn("alice", str(result))

    def test_affected_users_are_pseudonymous_deduplicated_and_paginated(self):
        analysis, _, api_id = detail_fixture()
        with patch(
            "blast_radius.api_detail._cached_watchlist",
            new=AsyncMock(return_value=analysis),
        ):
            result = asyncio.run(
                blast_radius_api_failure_users(api_id, "dev", "15m", 0, 1)
            )
        self.assertEqual(result["totalUsers"], 2)
        self.assertEqual(len(result["users"]), 1)
        user = result["users"][0]
        self.assertTrue(user["userId"].startswith("user-"))
        self.assertTrue(all(
            request_id.startswith("REQ-") for request_id in user["requestIds"]
        ))
        self.assertFalse(any(
            request_id in {"root-1", "root-2", "related-1", "related-2"}
            for request_id in user["requestIds"]
        ))
        self.assertNotIn("alice", str(result))
        self.assertEqual(user["failedRequests"], 1)
        self.assertTrue(user["requestIds"])

        partial_analysis, _, partial_api_id = detail_fixture(data_status="PARTIAL")
        with patch(
            "blast_radius.api_detail._cached_watchlist",
            new=AsyncMock(return_value=partial_analysis),
        ):
            partial_result = asyncio.run(
                blast_radius_api_failure_users(
                    partial_api_id, "dev", "15m", 0, 10
                )
            )
        self.assertEqual(partial_result["dataStatus"], "PARTIAL")
        self.assertIsNone(partial_result["totalUsers"])
        self.assertFalse(partial_result["isExact"])

    def test_correlation_context_uses_bounded_batches_and_cache(self):
        analysis, context, _ = detail_fixture()
        analysis["failures"] = analysis["failures"][:2]
        context_entries = context["entries"]
        queries = []

        async def query(query, start, end, limit):
            queries.append((query, limit))
            return context_entries

        with patch("blast_radius.service._query_window", new=AsyncMock(side_effect=query)):
            loaded = asyncio.run(api_detail._load_correlation_context(analysis))
        self.assertEqual(loaded["dataStatus"], "AVAILABLE")
        self.assertEqual(len(queries), 1)
        self.assertIn('{env="dev",app="backend"}', queries[0][0])
        self.assertLessEqual(queries[0][1], 5000)

        with patch(
            "blast_radius.service._query_window",
            new=AsyncMock(return_value=context_entries),
        ) as query:
            asyncio.run(api_detail._cached_correlation_context(analysis))
            asyncio.run(api_detail._cached_correlation_context(analysis))
        self.assertEqual(query.await_count, 1)

    def test_correlation_context_reuses_watchlist_error_evidence(self):
        analysis, context, _ = detail_fixture()
        analysis["failures"] = analysis["failures"][:2]
        analysis["requestContextEntries"] = [
            entry for entry in context["entries"]
            if entry.get("request_id") == "root-1"
        ]
        remaining_entries = [
            entry for entry in context["entries"]
            if entry.get("request_id") == "root-2"
        ]
        queries = []

        async def query(query_text, _start, _end, _limit):
            queries.append(query_text)
            return remaining_entries

        with patch("blast_radius.service._query_window", new=AsyncMock(side_effect=query)):
            loaded = asyncio.run(api_detail._load_correlation_context(analysis))
        self.assertEqual(loaded["dataStatus"], "AVAILABLE")
        self.assertEqual(len(queries), 1)
        self.assertNotIn("root-1", queries[0])
        self.assertIn(r"root\\-2", queries[0])
        self.assertEqual(
            {entry["request_id"] for entry in loaded["entries"]},
            {"root-1", "root-2"},
        )

    def test_context_limit_marks_detail_partial(self):
        analysis, context, _ = detail_fixture()
        analysis["failures"] = analysis["failures"][:2]
        first_id = analysis["failures"][0]["requestId"]
        entries = [
            entry for entry in context["entries"]
            if entry.get("request_id") == first_id
        ]
        with (
            patch("blast_radius.api_detail.BLAST_RADIUS_QUERY_LIMIT", 1),
            patch(
                "blast_radius.service._query_window",
                new=AsyncMock(return_value=entries),
            ),
        ):
            result = asyncio.run(api_detail._load_correlation_context(analysis))
        self.assertEqual(result["dataStatus"], "PARTIAL")
        self.assertTrue(result["warnings"])

    def test_partial_correlation_evidence_is_not_reported_as_exact(self):
        analysis, context, api_id = detail_fixture()
        context["dataStatus"] = "PARTIAL"
        context["warnings"] = ["Some request context was not returned."]
        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            detail = asyncio.run(
                api_detail.api_failure_detail(api_id, "dev", "15m")
            )
        self.assertEqual(detail["dataStatus"], "PARTIAL")
        self.assertTrue(detail["timeline"]["isComplete"])
        self.assertFalse(detail["impact"]["isComplete"])

        patches = self._patch_bundle_sources(analysis, context)
        with patches[0], patches[1]:
            logs = asyncio.run(
                api_detail.api_failure_logs(
                    api_id, "dev", "15m", None, None, None, 0, 10
                )
            )
        self.assertFalse(logs["isExact"])
        self.assertIsNone(logs["totalEntries"])

    def test_timeline_includes_events_at_the_window_end(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        end = start + timedelta(minutes=15)
        records = [{
            "timestamp": end.isoformat(),
            "status": 500,
            "requestId": "end-boundary",
        }]
        buckets = api_detail._timeline_records(records, start, end, 60)
        self.assertEqual(list(buckets), [14])

    def test_graph_limits_keep_node_edge_references_valid(self):
        analysis, context, api_id = detail_fixture()
        with (
            patch(
                "blast_radius.api_detail._cached_watchlist",
                new=AsyncMock(return_value=analysis),
            ),
            patch(
                "blast_radius.api_detail._cached_correlation_context",
                new=AsyncMock(return_value=context),
            ),
        ):
            bundle = asyncio.run(api_detail._detail_bundle(api_id, "dev", "15m"))
        distribution = [
            {"status": status, "count": 1, "percentage": 1.0}
            for status in range(400, 650)
        ]
        graph = api_detail._build_graph(bundle, distribution, [])
        node_ids = {node["id"] for node in graph["nodes"]}
        self.assertLessEqual(len(node_ids), api_detail.MAX_GRAPH_NODES)
        self.assertLessEqual(len(graph["edges"]), api_detail.MAX_GRAPH_EDGES)
        self.assertTrue(graph["truncated"])
        self.assertGreater(graph["omittedNodes"], 0)
        self.assertGreater(graph["omittedEdges"], 0)
        self.assertTrue(all(
            edge["source"] in node_ids and edge["target"] in node_ids
            for edge in graph["edges"]
        ))
        self.assertEqual(len(graph["nodes"]), len(node_ids))
        self.assertEqual(
            len(graph["edges"]),
            len({edge["id"] for edge in graph["edges"]}),
        )

    def test_detail_logs_and_users_routes_require_existing_token(self):
        analysis, context, api_id = detail_fixture()
        with (
            patch("core.security.REQUEST_INVESTIGATION_TOKEN", "test-token"),
            patch(
                "blast_radius.api_detail._cached_watchlist",
                new=AsyncMock(return_value=analysis),
            ),
            patch(
                "blast_radius.api_detail._cached_correlation_context",
                new=AsyncMock(return_value=context),
            ),
            TestClient(app) as client,
        ):
            paths = [
                f"/blast-radius/api-failures/{api_id}?env=dev&window=15m",
                f"/blast-radius/api-failures/{api_id}/logs?env=dev&window=15m",
                f"/blast-radius/api-failures/{api_id}/users?env=dev&window=15m",
            ]
            denied = [client.get(path) for path in paths]
            accepted = [
                client.get(
                    path,
                    headers={"X-Request-Investigation-Token": "test-token"},
                )
                for path in paths
            ]
        self.assertEqual([response.status_code for response in denied], [401, 401, 401])
        self.assertEqual([response.status_code for response in accepted], [200, 200, 200])


if __name__ == "__main__":
    unittest.main()
