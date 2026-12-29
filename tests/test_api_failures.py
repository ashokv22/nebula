import asyncio
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from blast_radius import api_failures
from blast_radius.router import blast_radius_api_failures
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


def end_entry(timestamp, request_id, user, method, endpoint, status):
    return make_entry(
        timestamp, request_id, user, "INFO",
        f"REQ END | method={method} | uri={endpoint} | status={status}",
    )


class ApiFailureWatchlistTests(unittest.TestCase):
    def setUp(self):
        api_failures._watchlist_cache.clear()
        api_failures._watchlist_locks.clear()

    def _query_fixture(self, failures, successes):
        coverage = make_entry(
            datetime.now(timezone.utc).isoformat(), "coverage-id", "test-user",
            "INFO", "coverage marker",
        )

        async def query(query, start, end, _limit):
            if "REQ END" in query and "[45]" in query:
                return [
                    entry for entry in failures
                    if start <= datetime.fromisoformat(entry["timestamp"]) <= end
                ]
            if ' |= "REQ END"' in query:
                return [
                    entry for entry in successes
                    if start <= datetime.fromisoformat(entry["timestamp"]) <= end
                ]
            return [coverage]

        return query

    def test_failure_query_only_targets_failed_http_end_markers(self):
        query = api_failures._failure_marker_query('{env="dev",app="backend"}')
        pattern = json.loads(query.split("|~", 1)[1].strip())
        self.assertIn("REQ END", pattern)
        self.assertIn("[45]", pattern)
        self.assertNotIn(r"\bERROR\b", pattern)

    def test_status_mentioned_outside_request_fields_is_not_an_http_failure(self):
        entry = make_entry(
            datetime.now(timezone.utc).isoformat(),
            "not-a-status-field", "alice", "INFO",
            "REQ END | method=POST | uri=/api/submit | note=status=500",
        )
        records, invalid = api_failures._request_records([entry])
        self.assertEqual(records, [])
        self.assertEqual(invalid, 1)

    def test_deduplicates_requests_groups_methods_and_counts_statuses(self):
        now = datetime.now(timezone.utc)
        current = now - timedelta(minutes=10)
        failures = [
            end_entry(current.isoformat(), "post-request", "alice", "POST", "/loan/12345/submit", 500),
            end_entry(current.isoformat(), "post-request", "alice", "POST", "/loan/12345/submit", 502),
            end_entry(current.isoformat(), "get-request", "bob", "GET", "/loan/12345/submit", 401),
            make_entry(
                current.isoformat(), "error-only", "carol", "ERROR",
                "com.example.FailureException: application failure",
            ),
        ]
        successes = [
            end_entry(
                (now - timedelta(minutes=8)).isoformat(),
                "post-success", "alice", "POST", "/loan/99999/submit", 200,
            ),
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture(failures, successes),
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "dev", "1h", None, None, None, "failures", 0, 50
                )
            )

        self.assertEqual(result["dataStatus"], "AVAILABLE")
        self.assertEqual(result["summary"]["totalApis"], 2)
        self.assertEqual(result["summary"]["failedRequests"], 2)
        by_method = {api["method"]: api for api in result["apis"]}
        self.assertEqual(set(by_method), {"GET", "POST"})
        post = by_method["POST"]
        self.assertEqual(post["endpoint"], "/loan/:id/submit")
        self.assertEqual(post["failedRequests"], 1)
        self.assertEqual(post["uniqueRequestIds"], 1)
        self.assertEqual(post["statusDistribution"], {"502": 1})
        self.assertEqual(post["affectedUsers"], 1)
        self.assertEqual(post["condition"], "DEGRADED")
        self.assertEqual(post["totalRequests"], 2)
        self.assertEqual(post["failureRate"], 50.0)
        self.assertEqual(by_method["GET"]["statusDistribution"], {"401": 1})
        self.assertEqual(by_method["GET"]["condition"], "NORMAL")
        self.assertEqual(by_method["GET"]["trend"], "UNKNOWN")
        self.assertNotIn("error-only", json.dumps(result))

    def test_isolated_401_does_not_degrade_and_zero_baseline_is_unknown(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=2)).isoformat(),
                "auth-request", "alice", "GET", "/auth/session", 401,
            )
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture(failures, []),
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "uat", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(result["apis"][0]["condition"], "NORMAL")
        self.assertEqual(result["apis"][0]["trend"], "UNKNOWN")
        self.assertIsNone(result["apis"][0]["trendData"]["changePercent"])

    def test_4xx_condition_uses_request_context_and_expected_validation_evidence(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=5)).isoformat(),
                f"validation-{index}", f"user-{index}", "POST",
                "/api/esign/initiate", 400,
            )
            for index in range(5)
        ]
        successes = [
            end_entry(
                (now - timedelta(minutes=4)).isoformat(),
                f"success-{index}", f"success-user-{index}", "POST",
                "/api/esign/initiate", 200,
            )
            for index in range(15)
        ]
        error_entries = [
            make_entry(
                entry["timestamp"], entry["request_id"], entry["user"], "ERROR",
                "com.example.MethodArgumentNotValidException: invalid signing fields",
            )
            for entry in failures
        ]
        coverage = make_entry(
            now.isoformat(), "coverage-id", "test-user", "INFO", "coverage marker"
        )

        async def query(query_text, start, end, _limit):
            if "REQ END" in query_text and "[45]" in query_text:
                return failures
            if '|= "REQ END"' in query_text:
                return successes
            if "REQ END" not in query_text and "|~" in query_text:
                return [
                    entry for entry in error_entries
                    if start <= datetime.fromisoformat(entry["timestamp"]) <= end
                ]
            return [coverage]

        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=query,
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "uat", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(result["dataStatus"], "AVAILABLE")
        self.assertEqual(result["apis"][0]["condition"], "NORMAL")
        self.assertTrue(result["apis"][0]["conditionEvidenceComplete"])
        self.assertEqual(result["apis"][0]["totalRequests"], 20)
        self.assertEqual(result["apis"][0]["failureRate"], 25.0)

    def test_abnormal_4xx_fails_only_degrade_with_reliable_sample_and_rate(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=5)).isoformat(),
                f"abnormal-{index}", f"user-{index}", "POST",
                "/api/esign/initiate", 400,
            )
            for index in range(8)
        ]
        successes = [
            end_entry(
                (now - timedelta(minutes=4)).isoformat(),
                f"success-{index}", f"success-user-{index}", "POST",
                "/api/esign/initiate", 200,
            )
            for index in range(12)
        ]
        error_entries = [
            make_entry(
                entry["timestamp"], entry["request_id"], entry["user"], "ERROR",
                "com.example.UnexpectedStateException: downstream state conflict",
            )
            for entry in failures
        ]

        async def query(query_text, start, end, _limit):
            if "REQ END" in query_text and "[45]" in query_text:
                return failures
            if '|= "REQ END"' in query_text:
                return successes
            if "REQ END" not in query_text and "|~" in query_text:
                return error_entries
            return [make_entry(
                now.isoformat(), "coverage-id", "test-user", "INFO", "coverage marker"
            )]

        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=query,
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "uat", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(result["apis"][0]["condition"], "DEGRADED")
        self.assertTrue(result["apis"][0]["conditionEvidenceComplete"])
        self.assertEqual(result["apis"][0]["failedRequests"], 8)

    def test_unrecognized_4xx_error_context_remains_unknown(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=5)).isoformat(),
                f"unknown-{index}", f"user-{index}", "POST",
                "/api/esign/initiate", 400,
            )
            for index in range(5)
        ]
        successes = [
            end_entry(
                (now - timedelta(minutes=4)).isoformat(),
                f"success-{index}", f"success-user-{index}", "POST",
                "/api/esign/initiate", 200,
            )
            for index in range(15)
        ]
        error_entries = [
            make_entry(
                entry["timestamp"], entry["request_id"], entry["user"], "ERROR",
                "request could not be completed",
            )
            for entry in failures
        ]

        async def query(query_text, _start, _end, _limit):
            if "REQ END" in query_text and "[45]" in query_text:
                return failures
            if '|= "REQ END"' in query_text:
                return successes
            if "REQ END" not in query_text and "|~" in query_text:
                return error_entries
            return [make_entry(
                now.isoformat(), "coverage-id", "test-user", "INFO", "coverage marker"
            )]

        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=query,
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "uat", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(result["apis"][0]["condition"], "UNKNOWN")
        self.assertFalse(result["apis"][0]["conditionEvidenceComplete"])

    def test_abnormal_4xx_below_minimum_reliable_sample_stays_unknown(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=5)).isoformat(),
                f"small-sample-{index}", f"user-{index}", "POST",
                "/api/esign/initiate", 400,
            )
            for index in range(5)
        ]
        successes = [
            end_entry(
                (now - timedelta(minutes=4)).isoformat(),
                f"small-success-{index}", f"success-user-{index}", "POST",
                "/api/esign/initiate", 200,
            )
            for index in range(5)
        ]
        error_entries = [
            make_entry(
                entry["timestamp"], entry["request_id"], entry["user"], "ERROR",
                "com.example.UnexpectedStateException: downstream state conflict",
            )
            for entry in failures
        ]

        async def query(query_text, _start, _end, _limit):
            if "REQ END" in query_text and "[45]" in query_text:
                return failures
            if '|= "REQ END"' in query_text:
                return successes
            if "REQ END" not in query_text and "|~" in query_text:
                return error_entries
            return [make_entry(
                now.isoformat(), "coverage-id", "test-user", "INFO", "coverage marker"
            )]

        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=query,
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "uat", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(result["apis"][0]["totalRequests"], 10)
        self.assertEqual(result["apis"][0]["condition"], "UNKNOWN")
        self.assertTrue(result["apis"][0]["conditionEvidenceComplete"])

    def test_missing_users_report_lower_bound_and_current_failure_span(self):
        now = datetime.now(timezone.utc)
        previous = end_entry(
            (now - timedelta(minutes=20)).isoformat(),
            "old-request", "old-user", "POST", "/api/submit", 500,
        )
        current = [
            end_entry(
                (now - timedelta(minutes=2)).isoformat(),
                "current-known", "known-user", "POST", "/api/submit", 500,
            ),
            end_entry(
                (now - timedelta(minutes=2)).isoformat(),
                "current-unknown", None, "POST", "/api/submit", 500,
            ),
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture([previous, *current], []),
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "dev", "15m", None, None, None, "failures", 0, 50
                )
            )
        api = result["apis"][0]
        self.assertIsNone(api["affectedUsers"])
        self.assertEqual(api["observedAffectedUsers"], 1)
        self.assertFalse(api["affectedUsersComplete"])
        self.assertEqual(api["firstSeen"], api["lastSeen"])
        self.assertEqual(api["observedDurationSeconds"], 0)
        self.assertEqual(result["summary"]["observedAffectedUsers"], 1)
        self.assertIsNone(result["summary"]["affectedUsers"])

    def test_comparison_trend_and_resolution_need_current_success_evidence(self):
        now = datetime.now(timezone.utc)
        previous = end_entry(
            (now - timedelta(minutes=20)).isoformat(),
            "previous-failure", "alice", "POST", "/api/submit", 500,
        )
        current_failures = [
            end_entry(
                (now - timedelta(minutes=5)).isoformat(),
                "current-failure-1", "alice", "POST", "/api/submit", 500,
            ),
            end_entry(
                (now - timedelta(minutes=4)).isoformat(),
                "current-failure-2", "bob", "POST", "/api/submit", 502,
            ),
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture([previous, *current_failures], []),
        ):
            increasing = asyncio.run(
                blast_radius_api_failures(
                    "dev", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(increasing["apis"][0]["trend"], "WORSENING")
        self.assertEqual(increasing["apis"][0]["trendData"]["changePercent"], 100.0)

        one_previous = end_entry(
            (now - timedelta(minutes=20)).isoformat(),
            "historical-failure", "alice", "POST", "/api/submit", 500,
        )
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture([one_previous], []),
        ):
            declining = asyncio.run(
                blast_radius_api_failures(
                    "uat", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(declining["apis"][0]["trend"], "IMPROVING")
        self.assertEqual(declining["apis"][0]["condition"], "UNKNOWN")

        recovery_success = end_entry(
            (now - timedelta(minutes=2)).isoformat(),
            "current-success", "alice", "POST", "/api/submit", 200,
        )
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture([one_previous], [recovery_success]),
        ):
            resolved = asyncio.run(
                blast_radius_api_failures(
                    "prod", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(resolved["apis"][0]["condition"], "RESOLVED")

    def test_status_filter_pagination_and_stable_ids(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=3)).isoformat(),
                "status-401", "alice", "GET", "/api/items/12345", 401,
            ),
            end_entry(
                (now - timedelta(minutes=2)).isoformat(),
                "status-500", "bob", "GET", "/api/users/67890", 500,
            ),
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture(failures, []),
        ):
            first = asyncio.run(
                blast_radius_api_failures(
                    "dev", "30m", 401, "get", None, "recent", 0, 1
                )
            )
            second = asyncio.run(
                blast_radius_api_failures(
                    "dev", "30m", 401, "GET", None, "recent", 0, 1
                )
            )
            first_page = asyncio.run(
                blast_radius_api_failures(
                    "dev", "30m", None, None, None, "recent", 0, 1
                )
            )
            second_page = asyncio.run(
                blast_radius_api_failures(
                    "dev", "30m", None, None, None, "recent", 1, 1
                )
            )
        self.assertEqual(first["pagination"]["total"], 1)
        self.assertFalse(first["pagination"]["hasMore"])
        self.assertEqual(first["apis"][0]["apiId"], second["apis"][0]["apiId"])
        self.assertEqual(first["apis"][0]["statusDistribution"], {"401": 1})
        self.assertEqual(first_page["pagination"]["total"], 2)
        self.assertTrue(first_page["pagination"]["hasMore"])
        self.assertEqual(first_page["apis"][0]["endpoint"], "/api/users/:id")
        self.assertEqual(second_page["apis"][0]["endpoint"], "/api/items/:id")

    def test_http_route_and_response_model(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=1)).isoformat(),
                "route-request", "alice", "POST", "/api/items/12345", 503,
            )
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture(failures, []),
        ):
            response = TestClient(app).get(
                "/blast-radius/api-failures?env=dev&window=15m&method=post"
            )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual(result["dataStatus"], "AVAILABLE")
        self.assertEqual(result["apis"][0]["method"], "POST")
        self.assertIn("pagination", result)

    def test_missing_request_ids_make_failure_rate_unavailable(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=3)).isoformat(),
                None, "alice", "POST", "/api/submit", 500,
            )
        ]
        successes = [
            end_entry(
                (now - timedelta(minutes=2)).isoformat(),
                None, "alice", "POST", "/api/submit", 200,
            )
        ]
        with patch(
            "blast_radius.api_failures._query_window",
            side_effect=self._query_fixture(failures, successes),
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "dev", "15m", None, None, None, "failures", 0, 50
                )
            )
        api = result["apis"][0]
        self.assertIsNone(api["totalRequests"])
        self.assertIsNone(api["failureRate"])
        self.assertFalse(api["failureRateAvailable"])
        self.assertIsNone(api["uniqueRequestIds"])

    def test_partial_loki_results_are_not_reported_as_exact(self):
        now = datetime.now(timezone.utc)
        failures = [
            end_entry(
                (now - timedelta(minutes=1)).isoformat(),
                "limited-request", "alice", "POST", "/api/submit", 500,
            )
        ]
        with (
            patch("blast_radius.api_failures.BLAST_RADIUS_QUERY_LIMIT", 1),
            patch(
                "blast_radius.api_failures._query_window",
                side_effect=self._query_fixture(failures, []),
            ),
        ):
            result = asyncio.run(
                blast_radius_api_failures(
                    "dev", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(result["dataStatus"], "PARTIAL")
        self.assertFalse(result["pagination"]["isExact"])
        self.assertIsNone(result["pagination"]["total"])
        self.assertIsNone(result["summary"]["failedRequests"])
        self.assertIsNone(result["apis"][0]["affectedUsers"])
        self.assertEqual(result["apis"][0]["observedAffectedUsers"], 1)
        self.assertFalse(result["apis"][0]["affectedUsersComplete"])
        self.assertIsNone(result["apis"][0]["uniqueRequestIds"])
        self.assertTrue(result["warnings"])

    def test_no_data_and_loki_unavailable_are_explicit(self):
        with patch(
            "blast_radius.api_failures._query_window",
            new=AsyncMock(return_value=[]),
        ):
            no_data = asyncio.run(
                blast_radius_api_failures(
                    "dev", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(no_data["dataStatus"], "NO_DATA")
        self.assertIsNone(no_data["summary"]["totalApis"])

        with patch(
            "blast_radius.api_failures._query_window",
            new=AsyncMock(side_effect=HTTPException(502, "Loki unavailable")),
        ):
            unavailable = asyncio.run(
                blast_radius_api_failures(
                    "prod", "15m", None, None, None, "failures", 0, 50
                )
            )
        self.assertEqual(unavailable["dataStatus"], "UNAVAILABLE")
        self.assertTrue(unavailable["warnings"])

    def test_concurrent_watchlist_requests_share_analysis(self):
        async def delayed_load(environment, window):
            await asyncio.sleep(0.01)
            return {"environment": environment, "window": window}

        async def run():
            return await asyncio.gather(
                api_failures._cached_watchlist("uat", "15m"),
                api_failures._cached_watchlist("uat", "15m"),
            )

        with patch(
            "blast_radius.api_failures._load_watchlist",
            new=AsyncMock(side_effect=delayed_load),
        ) as load:
            asyncio.run(run())
        self.assertEqual(load.await_count, 1)


if __name__ == "__main__":
    unittest.main()
