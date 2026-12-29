import asyncio
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from blast_radius import service
from core.config import selector_for_blast_radius_environment, selector_for_environment
from lens import loki
from main import app
from lens.parser import parse_entry


def make_entry(timestamp, request_id, user, level, message, logger="example.Api"):
    parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    ns = str(int(parsed_timestamp.timestamp() * 1_000_000_000))
    line_timestamp = parsed_timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return parse_entry(
        ns,
        f"{line_timestamp} [worker-1] {level} [{request_id or ''},{user or ''}] "
        f"[123] --- {logger} : {message}",
    )


def failed_request(timestamp, request_id, user, message, endpoint="/api/application/123456"):
    return [
        make_entry(
            timestamp, request_id, user, "INFO",
            f"REQ START | method=POST | uri={endpoint}",
        ),
        make_entry(timestamp, request_id, user, "ERROR", message, "example.VendorClient"),
        make_entry(
            timestamp, request_id, user, "INFO",
            f"REQ END | method=POST | uri={endpoint} | status=500",
        ),
    ]


class FakeLokiResponse:
    def raise_for_status(self):
        pass

    def json(self):
        return {
            "status": "success",
            "data": {
                "result": [{
                    "stream": {"env": "dev", "service_name": "backend"},
                    "values": [[
                        "1791887394971000000",
                        "2026-10-13 10:29:54.971 [worker] INFO [request-1,user-1] "
                        "[123] --- example.Logger : sample",
                    ]],
                }],
            },
        }


class FakeLokiClient:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def get(self, *_args, **_kwargs):
        return FakeLokiResponse()


class BlastRadiusTests(unittest.TestCase):
    def setUp(self):
        service._analysis_cache.clear()
        service._analysis_locks.clear()

    def test_blast_radius_environment_selectors_are_isolated(self):
        self.assertEqual(
            selector_for_blast_radius_environment("dev"),
            '{env="dev",app="backend"}',
        )
        self.assertEqual(
            selector_for_blast_radius_environment("uat"),
            selector_for_environment("uat"),
        )
        self.assertEqual(
            selector_for_blast_radius_environment("prod"),
            selector_for_environment("prod"),
        )

    def test_logql_filters_failures_and_limits_success_search_to_known_endpoints(self):
        failure_query = service._failure_query('{env="dev",app="backend"}')
        self.assertIn('{env="dev",app="backend"}', failure_query)
        failure_pattern = json.loads(failure_query.split("|~", 1)[1].strip())
        self.assertIn(r"\bERROR\b", failure_pattern)
        self.assertIn("REQ END", failure_pattern)
        request_query = service._request_context_query(
            '{env="dev",app="backend"}', ["request-1", "request.2"]
        )
        request_pattern = json.loads(request_query.split("|~", 1)[1].strip())
        self.assertIn(r"request\.2", request_pattern)
        success_query = service._success_endpoint_query(
            '{env="dev",app="backend"}', ["/api/app/:id"]
        )
        self.assertIn("REQ END", success_query)
        self.assertIn(r"[^/|? ]+", success_query)
        success_status_pattern = json.loads(success_query.rsplit("|~", 1)[1].strip())
        self.assertIn("[1-3]", success_status_pattern)
        self.assertNotIn("INFO", success_query)

    def test_loki_labels_are_opt_in_for_existing_callers(self):
        async def query_both():
            plain = await loki.loki_query("{}", 1, 10)
            labeled = await loki.loki_query("{}", 1, 10, include_labels=True)
            return plain, labeled

        with patch("lens.loki.httpx.AsyncClient", side_effect=lambda **_: FakeLokiClient()):
            plain, labeled = asyncio.run(query_both())
        self.assertNotIn("labels", plain[0])
        self.assertEqual(labeled[0]["labels"]["service_name"], "backend")

    def test_vendor_detection_requires_an_explicit_feign_marker(self):
        explicit = {
            "logger": "example.Service",
            "message": "[FeignKeilodofinClient#saveLoan] failed",
        }
        generic_client = {
            "logger": "example.GenericClient",
            "message": "request failed",
        }
        self.assertEqual(service._integration_for([explicit]), "Keilodofin")
        self.assertIsNone(service._integration_for([generic_client]))

    def test_dynamic_paths_and_fingerprints_are_normalized(self):
        self.assertEqual(
            service.normalize_endpoint("/api/application/123456?expand=true"),
            "/api/application/:id",
        )
        self.assertEqual(
            service.normalize_endpoint(
                "/api/application/550e8400-e29b-41d4-a716-446655440000"
            ),
            "/api/application/:id",
        )
        first = failed_request(
            "2026-12-27T16:00:00Z", "request-one", "user-one",
            "com.example.TimeoutException: requestId=request-one at 2026-12-27T16:00:00Z "
            "applicationId=123456 timed out",
        )
        second = failed_request(
            "2026-12-27T16:01:00Z", "request-two", "user-two",
            "com.example.TimeoutException: requestId=request-two at 2026-12-27T16:01:00Z "
            "applicationId=765432 timed out",
        )
        first_fingerprint = service._request_records(first)[0]["fingerprint"]
        second_fingerprint = service._request_records(second)[0]["fingerprint"]
        self.assertEqual(first_fingerprint, second_fingerprint)
        changed_status = failed_request(
            "2026-12-27T16:02:00Z", "request-three", "user-three",
            "com.example.TimeoutException: requestId=request-three at 2026-12-27T16:02:00Z "
            "applicationId=999999 timed out",
        )
        changed_status[-1] = make_entry(
            "2026-12-27T16:02:00Z", "request-three", "user-three", "INFO",
            "REQ END | method=POST | uri=/api/application/123456 | status=502",
        )
        self.assertEqual(
            first_fingerprint,
            service._request_records(changed_status)[0]["fingerprint"],
        )

    def test_fingerprints_redact_runtime_ids_but_preserve_meaningful_reasons(self):
        first_message = (
            "user alice.smith got a com.example.IncompleteLoanSubmissionException: "
            "missing employer details applicationId=APP-1042"
        )
        second_message = (
            "user bob.jones got a com.example.IncompleteLoanSubmissionException: "
            "missing employer details applicationId=APP-9981"
        )
        first = failed_request(
            "2026-12-27T16:00:00Z", "request-one", "alice", first_message
        )
        second = failed_request(
            "2026-12-27T16:01:00Z", "request-two", "bob", second_message,
            "/api/another-route",
        )
        first_record = service._request_records(first)[0]
        second_record = service._request_records(second)[0]
        self.assertEqual(first_record["fingerprint"], second_record["fingerprint"])
        self.assertNotIn("alice.smith", first_record["message"])
        self.assertNotIn("APP-1042", first_record["message"])
        self.assertIn("missing employer details", first_record["message"])

        different_reason = failed_request(
            "2026-12-27T16:02:00Z", "request-three", "carol",
            "user carol got a com.example.IncompleteLoanSubmissionException: "
            "missing identity document applicationId=APP-5555",
        )
        self.assertNotEqual(
            first_record["fingerprint"],
            service._request_records(different_reason)[0]["fingerprint"],
        )

    def test_fingerprint_normalizes_ids_uuids_timestamps_and_user_paths(self):
        first_message = (
            "com.example.SubmissionException: leadId=LEAD-1024 "
            "relatedPartyId=PARTY-1024 requestId=req-101 correlationId=corr-101 "
            "at 2026-12-27T16:00:00Z uuid=550e8400-e29b-41d4-a716-446655440000"
        )
        second_message = (
            "com.example.SubmissionException: leadId=LEAD-9988 "
            "relatedPartyId=PARTY-9988 requestId=req-202 correlationId=corr-202 "
            "at 2026-12-28T17:01:00Z uuid=9f8c7d6e-5a4b-3c2d-1e0f-aabbccddeeff"
        )
        first = failed_request(
            "2026-12-27T16:00:00Z", "request-one", "alice",
            first_message, "/api/related-party/PARTY-1024",
        )
        second = failed_request(
            "2026-12-28T17:01:00Z", "request-two", "bob",
            second_message, "/api/related-party/PARTY-9988",
        )
        first_record = service._request_records(first)[0]
        second_record = service._request_records(second)[0]
        self.assertEqual(first_record["endpoint"], "/api/related-party/:id")
        self.assertEqual(first_record["fingerprint"], second_record["fingerprint"])
        self.assertNotIn("LEAD-1024", first_record["message"])
        self.assertNotIn("PARTY-1024", first_record["message"])
        self.assertNotIn("req-101", first_record["message"])
        self.assertNotIn("corr-101", first_record["message"])

    def test_duplicate_request_lines_count_once_and_unrelated_errors_separate(self):
        timestamp = "2026-12-27T16:00:00Z"
        entries = failed_request(
            timestamp, "same-request-id", "alex",
            "com.example.TimeoutException: upstream=vendor-a timed out",
        )
        entries.extend(failed_request(
            "2026-12-27T16:01:00Z", "other-request-id", "alex",
            "com.example.ValidationException: invalid payload",
        ))
        records = service._request_records(entries)
        failed = [record for record in records if record["failed"]]
        self.assertEqual(len(failed), 2)
        self.assertEqual(len({record["fingerprint"] for record in failed}), 2)
        self.assertEqual(len({record["userId"] for record in failed}), 1)

    def test_overview_deduplicates_users_across_incidents(self):
        entries = failed_request(
            "2026-12-27T16:00:00Z", "shared-user-request-1", "alex",
            "com.example.TimeoutException: timeout",
        )
        entries.extend(failed_request(
            "2026-12-27T16:01:00Z", "shared-user-request-2", "alex",
            "com.example.ValidationException: rejected",
            endpoint="/api/documents/123456",
        ))
        records = service._request_records(entries)
        now = datetime(2026, 12, 27, 16, 5, tzinfo=timezone.utc)
        incidents = service._build_incidents(
            records, entries, now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        overview = service._make_overview(
            "uat", "15m", now, "AVAILABLE", [], incidents, True
        )
        self.assertEqual(overview["metrics"]["activeIncidents"], 2)
        self.assertEqual(overview["metrics"]["affectedUsers"], 1)

    def test_missing_identifiers_do_not_merge_independent_errors(self):
        entries = [
            make_entry("2026-12-27T16:00:00Z", None, None, "ERROR", "First failure"),
            make_entry("2026-12-27T16:00:01Z", None, None, "ERROR", "Second failure"),
        ]
        records = service._request_records(entries)
        self.assertEqual(len(records), 2)
        self.assertTrue(all(record["requestId"] is None for record in records))
        self.assertTrue(all(record["userId"] is None for record in records))

    def test_user_failure_counts_keep_distinct_no_id_errors_at_same_timestamp(self):
        timestamp = "2026-12-27T16:00:00Z"
        entries = [
            make_entry(timestamp, None, "alex", "ERROR", "com.example.FailureException: failed"),
            make_entry(timestamp, None, "alex", "ERROR", "com.example.FailureException: failed"),
        ]
        records = service._request_records(entries)
        now = datetime(2026, 12, 27, 16, 5, tzinfo=timezone.utc)
        incidents = service._build_incidents(
            records, entries, now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        analysis = {
            "overview": {"dataStatus": "AVAILABLE", "environment": "uat"},
            "incidents": incidents,
        }
        users = service.incident_users(
            analysis, incidents[0]["incidentId"], offset=0, limit=10
        )
        self.assertEqual(users["users"][0]["failedRequests"], 2)

    def test_http_status_alone_does_not_merge_unrelated_endpoints(self):
        entries = [
            make_entry(
                "2026-12-27T16:00:00Z", "status-request-1", "alex", "INFO",
                "REQ END | method=GET | uri=/api/accounts | status=500",
            ),
            make_entry(
                "2026-12-27T16:00:01Z", "status-request-2", "jamie", "INFO",
                "REQ END | method=GET | uri=/api/documents | status=500",
            ),
        ]
        records = service._request_records(entries)
        self.assertEqual(len(records), 2)
        self.assertEqual(len({record["fingerprint"] for record in records}), 2)
        generic_errors = failed_request(
            "2026-12-27T16:02:00Z", "generic-status-1", "alex",
            "HTTP 500 Internal Server Error", "/api/accounts",
        )
        generic_errors.extend(failed_request(
            "2026-12-27T16:03:00Z", "generic-status-2", "jamie",
            "HTTP 500 Internal Server Error", "/api/documents",
        ))
        generic_records = service._request_records(generic_errors)
        self.assertEqual(
            len({record["fingerprint"] for record in generic_records if record["failed"]}),
            2,
        )

    def test_internal_failure_status_does_not_overwrite_final_http_status(self):
        entries = [
            make_entry(
                "2026-12-27T16:00:00Z", "status-distinction", "alex", "INFO",
                "REQ START | method=POST | uri=/api/accounts",
            ),
            make_entry(
                "2026-12-27T16:00:01Z", "status-distinction", "alex", "ERROR",
                "HTTP 502 from upstream",
            ),
            make_entry(
                "2026-12-27T16:00:02Z", "status-distinction", "alex", "INFO",
                "REQ END | method=POST | uri=/api/accounts | status=200",
            ),
        ]
        record = service._request_records(entries)[0]
        self.assertTrue(record["failed"])
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["failureStatus"], 502)

    def test_trend_zero_baseline_and_severity_thresholds(self):
        self.assertEqual(service._trend(3, 0, 900)["direction"], "EXPANDING")
        self.assertIsNone(service._trend(3, 0, 900)["changePercent"])
        self.assertEqual(service._trend(0, 4, 900)["changePercent"], -100.0)
        self.assertEqual(service._severity(10, 0), "HIGH")
        self.assertEqual(service._severity(1, 0), "LOW")
        self.assertEqual(service._severity(2, 0), "MODERATE")
        self.assertEqual(service._severity(1, 0, 2), "MODERATE")
        self.assertNotIn("alice", service._safe_message("/api?user=alice"))
        self.assertEqual(
            service._safe_message("REQ START | uri=/api/application/123456"),
            "REQ START | uri=/api/application/:id",
        )
        self.assertNotIn(
            "alex@example.com",
            service._safe_message("REQ START | uri=/api/users/alex@example.com"),
        )
        self.assertNotIn(
            "LEAD-123",
            service._safe_message("submission failed for leadId=LEAD-123"),
        )

    def test_incident_identifiers_are_stable_and_graph_has_supported_evidence(self):
        now = datetime(2026, 12, 27, 16, 5, tzinfo=timezone.utc)
        entries = failed_request(
            "2026-12-27T16:00:00Z", "stable-request-1", "alex",
            "com.example.TimeoutException: upstream=vendor-a timed out",
        )
        entries.extend(failed_request(
            "2026-12-27T16:01:00Z", "stable-request-2", "jamie",
            "com.example.TimeoutException: upstream=vendor-a timed out",
        ))
        records = service._request_records(entries)
        incidents = service._build_incidents(
            records, entries, now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        self.assertEqual(len(incidents), 1)
        incident_id = incidents[0]["incidentId"]
        self.assertEqual(
            incident_id,
            service._incident_id(incidents[0]["fingerprint"]),
        )
        details = service.incident_details(
            {
                "incidents": incidents,
                "overview": {"dataStatus": "AVAILABLE", "warnings": []},
            },
            incident_id,
        )
        node_types = {node["type"] for node in details["graph"]["nodes"]}
        self.assertTrue({"API", "ERROR_SIGNATURE", "USER_GROUP"} <= node_types)
        self.assertTrue(any(
            edge["relationship"] == "OBSERVED_ERROR"
            and edge["confidence"] == "CONFIRMED"
            for edge in details["graph"]["edges"]
        ))
        self.assertTrue(any(
            edge["relationship"] == "OBSERVED_UPSTREAM"
            and edge["confidence"] == "SUSPECTED"
            for edge in details["graph"]["edges"]
        ))
        node_ids = {node["id"] for node in details["graph"]["nodes"]}
        self.assertTrue(all(
            edge["source"] in node_ids and edge["target"] in node_ids
            for edge in details["graph"]["edges"]
        ))

    def test_shared_integration_links_distinct_fingerprints_as_suspected(self):
        entries = failed_request(
            "2026-12-27T16:00:00Z", "vendor-request-1", "alex",
            "com.example.TimeoutException: upstream=vendor-a timed out",
        )
        entries.extend(failed_request(
            "2026-12-27T16:01:00Z", "vendor-request-2", "jamie",
            "com.example.ValidationException: upstream=vendor-a rejected request",
        ))
        records = service._request_records(entries)
        now = datetime(2026, 12, 27, 16, 5, tzinfo=timezone.utc)
        incidents = service._build_incidents(
            records, entries, now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        self.assertEqual(len(incidents), 2)
        self.assertTrue(all(incident["relatedIncidents"] for incident in incidents))
        self.assertTrue(all(
            relation["confidence"] == "SUSPECTED"
            and "does not establish a common cause" in relation["explanation"]
            for incident in incidents for relation in incident["relatedIncidents"]
        ))

    def test_empty_logs_are_unknown_not_healthy(self):
        with patch("blast_radius.service.loki_query", new=AsyncMock(return_value=[])):
            result = asyncio.run(service.analyze("uat", "15m"))
        self.assertEqual(result["overview"]["operationalStatus"], "UNKNOWN")
        self.assertEqual(result["overview"]["dataStatus"], "NO_DATA")
        self.assertIsNone(result["overview"]["metrics"]["affectedUsers"])
        self.assertTrue(result["overview"]["warnings"])

    def test_loki_failure_returns_explicit_unavailable_state(self):
        with patch(
            "blast_radius.service.loki_query",
            new=AsyncMock(side_effect=HTTPException(status_code=502, detail="query failed")),
        ):
            result = asyncio.run(service.analyze("uat", "15m"))
        self.assertEqual(result["overview"]["dataStatus"], "UNAVAILABLE")
        self.assertEqual(result["overview"]["operationalStatus"], "UNKNOWN")
        self.assertIsNone(result["overview"]["metrics"]["activeIncidents"])

    def test_partial_results_do_not_claim_missing_incident_is_not_found(self):
        analysis = {
            "overview": {"dataStatus": "PARTIAL"},
            "incidents": [],
        }
        with self.assertRaises(HTTPException) as raised:
            service._incident_or_404(analysis, "BR-MISSING")
        self.assertEqual(raised.exception.status_code, 503)

    def test_truncated_loki_results_are_marked_partial(self):
        entries = failed_request(
            "2026-12-27T16:00:00Z", "truncated-request", "alex",
            "com.example.TimeoutException: timed out",
        )
        with (
            patch("blast_radius.service.BLAST_RADIUS_QUERY_LIMIT", len(entries)),
            patch("blast_radius.service.loki_query", new=AsyncMock(return_value=entries)),
        ):
            result = asyncio.run(service.analyze("uat", "15m"))
        self.assertEqual(result["overview"]["dataStatus"], "PARTIAL")
        self.assertIn("result limit", " ".join(result["overview"]["warnings"]).lower())

    def test_unparsed_lines_make_analysis_partial(self):
        entry = {
            "timestamp": "2026-12-27T16:00:00+00:00",
            "level": None,
            "request_id": None,
            "message": "unrecognized log line",
        }
        with patch("blast_radius.service.loki_query", new=AsyncMock(return_value=[entry])):
            result = asyncio.run(service.analyze("uat", "15m"))
        self.assertEqual(result["overview"]["dataStatus"], "PARTIAL")
        self.assertIn("did not match", " ".join(result["overview"]["warnings"]))

    def test_unparsed_coverage_probe_also_marks_analysis_partial(self):
        entry = {
            "timestamp": "2026-12-27T16:00:00+00:00",
            "level": None,
            "request_id": None,
            "message": "unrecognized log line",
        }

        async def query(query, *_args, **_kwargs):
            return [] if "|~" in query else [entry]

        with patch("blast_radius.service.loki_query", new=AsyncMock(side_effect=query)):
            result = asyncio.run(service.analyze("uat", "15m"))
        self.assertEqual(result["overview"]["dataStatus"], "PARTIAL")
        self.assertIn("did not match", " ".join(result["overview"]["warnings"]))

    def test_concurrent_requests_share_cached_analysis(self):
        async def delayed_query(*args, **kwargs):
            await asyncio.sleep(0.01)
            return []

        async def run_concurrently():
            return await asyncio.gather(
                service.analyze("uat", "15m"),
                service.analyze("uat", "15m"),
            )

        with patch("blast_radius.service.loki_query", new=AsyncMock(side_effect=delayed_query)) as query:
            asyncio.run(run_concurrently())
        self.assertEqual(query.await_count, 3)

    def test_recovery_requires_matching_successful_endpoint_evidence(self):
        entries = failed_request(
            "2026-12-27T15:50:00Z", "recovery-failure-1", "alex",
            "com.example.TimeoutException: timed out",
        )
        entries.extend(failed_request(
            "2026-12-27T15:55:00Z", "recovery-failure-2", "alex",
            "com.example.TimeoutException: timed out",
        ))
        entries.extend(failed_request(
            "2026-12-27T16:02:00Z", "recovery-failure-3", "alex",
            "com.example.TimeoutException: timed out",
        ))
        entries.append(make_entry(
            "2026-12-27T16:10:00Z", "recovery-success", "alex", "INFO",
            "REQ END | method=POST | uri=/api/application/123456 | status=200",
        ))
        records = service._request_records(entries)
        now = datetime(2026, 12, 27, 16, 15, tzinfo=timezone.utc)
        incidents = service._build_incidents(
            records, entries, now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        self.assertEqual(incidents[0]["status"], "RECOVERING")
        self.assertEqual(incidents[0]["trend"]["direction"], "CONTRACTING")
        no_success_incidents = service._build_incidents(
            service._request_records(entries[:-1]), entries[:-1],
            now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        self.assertEqual(no_success_incidents[0]["status"], "ACTIVE")

    def test_available_clean_logs_do_not_confirm_operational_health(self):
        overview = service._make_overview(
            "uat", "15m", datetime(2026, 12, 27, 16, 5, tzinfo=timezone.utc),
            "AVAILABLE", [], [], True,
        )
        self.assertEqual(overview["metrics"]["activeIncidents"], 0)
        self.assertEqual(overview["operationalStatus"], "UNKNOWN")

    def test_partial_coverage_cannot_confirm_resolution(self):
        entries = failed_request(
            "2026-12-27T15:50:00Z", "partial-recovery-failure", "alex",
            "com.example.TimeoutException: timed out",
        )
        entries.append(make_entry(
            "2026-12-27T16:10:00Z", "partial-recovery-success", "alex", "INFO",
            "REQ END | method=POST | uri=/api/application/123456 | status=200",
        ))
        records = service._request_records(entries)
        now = datetime(2026, 12, 27, 16, 15, tzinfo=timezone.utc)
        with patch("blast_radius.service.BLAST_RADIUS_RECOVERY_QUIET_SECONDS", 0):
            incidents = service._build_incidents(
                records, entries, now - timedelta(minutes=15), now,
                now - timedelta(minutes=30), now - timedelta(minutes=15),
                allow_resolved=False,
            )
        self.assertEqual(incidents[0]["status"], "RECOVERING")

    def test_all_incident_routes_match_response_contract_and_redact_users(self):
        entries = failed_request(
            "2026-12-27T16:00:00Z", "api-contract-request", "alex",
            "com.example.TimeoutException: upstream=vendor-a timed out",
        )
        records = service._request_records(entries)
        now = datetime(2026, 12, 27, 16, 5, tzinfo=timezone.utc)
        incidents = service._build_incidents(
            records, entries, now - timedelta(minutes=15), now,
            now - timedelta(minutes=30), now - timedelta(minutes=15),
        )
        analysis = {
            "overview": service._make_overview(
                "uat", "15m", now, "AVAILABLE", [], incidents, True
            ),
            "incidents": incidents,
        }
        incident_id = incidents[0]["incidentId"]
        with (
            patch("blast_radius.router.analyze", new=AsyncMock(return_value=analysis)),
            TestClient(app) as client,
        ):
            overview = client.get(
                "/blast-radius/overview", params={"env": "uat", "window": "15m"}
            )
            details = client.get(
                f"/blast-radius/incidents/{incident_id}",
                params={"env": "uat", "window": "15m"},
            )
            logs = client.get(
                f"/blast-radius/incidents/{incident_id}/logs",
                params={"env": "uat", "window": "15m", "limit": 10},
            )
            users = client.get(
                f"/blast-radius/incidents/{incident_id}/users",
                params={"env": "uat", "window": "15m", "limit": 10},
            )

        for response in (overview, details, logs, users):
            self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(overview.json()["incidents"][0]["incidentId"], incident_id)
        self.assertTrue(details.json()["graph"]["nodes"])
        self.assertEqual(logs.json()["returnedEntries"], 3)
        self.assertNotIn("123456", str(logs.json()))
        self.assertEqual(users.json()["totalUsers"], 1)
        self.assertNotIn("alex", str(users.json()))

    def test_incident_evidence_routes_use_existing_optional_token(self):
        unavailable = service.unavailable_analysis("uat", "15m", "Loki error")
        paths = (
            "/blast-radius/incidents/BR-NOT-FOUND",
            "/blast-radius/incidents/BR-NOT-FOUND/logs",
            "/blast-radius/incidents/BR-NOT-FOUND/users",
        )
        with (
            patch("core.security.REQUEST_INVESTIGATION_TOKEN", "test-secret"),
            patch("blast_radius.router.analyze", new=AsyncMock(return_value=unavailable)) as analyze,
            TestClient(app) as client,
        ):
            denied = [client.get(path) for path in paths]
            accepted = client.get(
                paths[0],
                headers={"X-Request-Investigation-Token": "test-secret"},
            )
        self.assertEqual([response.status_code for response in denied], [401, 401, 401])
        self.assertEqual(accepted.status_code, 503)
        analyze.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
