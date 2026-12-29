# Blast Radius API examples

All responses below are complete, sanitized fixture-based examples generated
from test-format Logback entries. They are illustrative, not live incident
data, and no production data was queried for this review.

## Overview with multiple active incidents

```json
{"environment":"uat","window":"15m","generatedAt":"2026-12-27T16:15:00+00:00","dataStatus":"AVAILABLE","operationalStatus":"DEGRADED","briefing":{"summary":"2 incidents detected. Keilodofin impact is expanding.","primaryConcern":"Keilodofin","assessment":"MODERATE network incident; classification is based on observed log evidence.","recommendedAction":"Check connectivity and timeout evidence for the affected dependency."},"metrics":{"activeIncidents":2,"affectedApis":2,"affectedUsers":2,"expandingIncidents":1,"recoveringIncidents":0},"incidents":[{"incidentId":"BR-E77C2B6A8A0D","integration":"Keilodofin","serviceName":"backend","category":"NETWORK","severity":"MODERATE","status":"ACTIVE","dominantError":"HTTP 500 — TimeoutException","firstSeen":"2026-12-27T15:50:00+00:00","lastSeen":"2026-12-27T16:10:00+00:00","durationSeconds":1200,"failedRequests":3,"affectedApis":1,"affectedUsers":2,"trend":{"direction":"EXPANDING","changePercent":200.0,"comparisonWindowSeconds":900,"metric":"FAILURE_VOLUME"},"sparkline":[{"timestamp":"2026-12-27T16:00:00+00:00","count":1},{"timestamp":"2026-12-27T16:02:30+00:00","count":0},{"timestamp":"2026-12-27T16:05:00+00:00","count":1},{"timestamp":"2026-12-27T16:07:30+00:00","count":0},{"timestamp":"2026-12-27T16:10:00+00:00","count":1},{"timestamp":"2026-12-27T16:12:30+00:00","count":0}]},{"incidentId":"BR-C78C6942E2B7","integration":null,"serviceName":"backend","category":"VENDOR","severity":"MODERATE","status":"ACTIVE","dominantError":"HTTP 500 — ValidationException","firstSeen":"2026-12-27T15:48:00+00:00","lastSeen":"2026-12-27T16:08:00+00:00","durationSeconds":1200,"failedRequests":2,"affectedApis":1,"affectedUsers":2,"trend":{"direction":"CONTRACTING","changePercent":-33.3,"comparisonWindowSeconds":900,"metric":"FAILURE_VOLUME"},"sparkline":[{"timestamp":"2026-12-27T16:00:00+00:00","count":0},{"timestamp":"2026-12-27T16:02:30+00:00","count":1},{"timestamp":"2026-12-27T16:05:00+00:00","count":0},{"timestamp":"2026-12-27T16:07:30+00:00","count":1},{"timestamp":"2026-12-27T16:10:00+00:00","count":0},{"timestamp":"2026-12-27T16:12:30+00:00","count":0}]}],"warnings":[]}
```

## Overview with no detected incidents

```json
{"environment":"dev","window":"30m","generatedAt":"2026-12-27T16:15:00+00:00","dataStatus":"AVAILABLE","operationalStatus":"UNKNOWN","briefing":{"summary":"No failures were observed in the analyzed logs; this is not proof of application health.","primaryConcern":null,"assessment":"No failure clusters were detected in the available observation window.","recommendedAction":"Confirm log coverage and review application health checks."},"metrics":{"activeIncidents":0,"affectedApis":0,"affectedUsers":0,"expandingIncidents":0,"recoveringIncidents":0},"incidents":[],"warnings":[]}
```

## Overview with no log data

```json
{"environment":"uat","window":"1h","generatedAt":"2026-12-27T16:15:00+00:00","dataStatus":"NO_DATA","operationalStatus":"UNKNOWN","briefing":{"summary":"No log data was returned for the selected comparison windows.","primaryConcern":null,"assessment":"Operational health and incident impact are unknown.","recommendedAction":"Check Loki ingestion and the selected environment."},"metrics":{"activeIncidents":null,"affectedApis":null,"affectedUsers":null,"expandingIncidents":null,"recoveringIncidents":null},"incidents":[],"warnings":["No log data was returned; absence of logs is not evidence of healthy operation."]}
```

## Overview with incomplete data

```json
{"environment":"uat","window":"6h","generatedAt":"2026-12-27T16:15:00+00:00","dataStatus":"PARTIAL","operationalStatus":"UNKNOWN","briefing":{"summary":"No failure clusters were detected in partial results; incident absence is unconfirmed.","primaryConcern":null,"assessment":"Loki evidence is incomplete, so no incident conclusion can be drawn.","recommendedAction":"Review the data completeness warning and query limits."},"metrics":{"activeIncidents":0,"affectedApis":0,"affectedUsers":0,"expandingIncidents":0,"recoveringIncidents":0},"incidents":[],"warnings":["Analysis is partial: failure query reached the Loki result limit. Counts may be lower bounds."]}
```

## Overview with Loki unavailable

```json
{"environment":"uat","window":"24h","generatedAt":"2026-12-27T16:15:00+00:00","dataStatus":"UNAVAILABLE","operationalStatus":"UNKNOWN","briefing":{"summary":"Operational status is unknown because usable log evidence is unavailable.","primaryConcern":null,"assessment":"No operational conclusion can be drawn from the available data.","recommendedAction":"Check Loki availability and log ingestion before assessing application health."},"metrics":{"activeIncidents":null,"affectedApis":null,"affectedUsers":null,"expandingIncidents":null,"recoveringIncidents":null},"incidents":[],"warnings":["Loki query failed; incident metrics and application health are unknown."]}
```

## Incident details with graph nodes and edges

```json
{"incident":{"incidentId":"BR-E77C2B6A8A0D","integration":"Keilodofin","serviceName":"backend","category":"NETWORK","severity":"MODERATE","status":"ACTIVE","dominantError":"HTTP 500 — TimeoutException","firstSeen":"2026-12-27T15:50:00+00:00","lastSeen":"2026-12-27T16:10:00+00:00","durationSeconds":1200,"failedRequests":3,"affectedApis":1,"affectedUsers":2,"trend":{"direction":"EXPANDING","changePercent":200.0,"comparisonWindowSeconds":900,"metric":"FAILURE_VOLUME"},"sparkline":[{"timestamp":"2026-12-27T16:00:00+00:00","count":1},{"timestamp":"2026-12-27T16:02:30+00:00","count":0},{"timestamp":"2026-12-27T16:05:00+00:00","count":1},{"timestamp":"2026-12-27T16:07:30+00:00","count":0},{"timestamp":"2026-12-27T16:10:00+00:00","count":1},{"timestamp":"2026-12-27T16:12:30+00:00","count":0}]},"classification":{"category":"NETWORK","confidence":"HIGH","evidence":["Network or connection error signature observed"]},"fingerprints":[{"fingerprint":"FP-AB80218A0E47F3BA","label":"HTTP 500 — TimeoutException","failedRequests":3}],"endpoints":[{"endpoint":"/api/application/:id","failedRequests":3}],"impact":{"failedRequests":3,"affectedApis":1,"affectedUsers":2,"firstSeen":"2026-12-27T15:50:00+00:00","lastSeen":"2026-12-27T16:10:00+00:00","durationSeconds":1200,"relatedIntegrations":["Keilodofin"],"affectedLeads":null},"recoveryEvidence":[],"graph":{"nodes":[{"id":"integration-c14aab60e9","type":"INTEGRATION","label":"Keilodofin","status":"ACTIVE","failedRequests":3,"count":null},{"id":"api-9ac9c8d173","type":"API","label":"/api/application/:id","status":"ACTIVE","failedRequests":3,"count":null},{"id":"error-ab80218a0e47f3ba","type":"ERROR_SIGNATURE","label":"HTTP 500 — TimeoutException","status":"ACTIVE","failedRequests":3,"count":null},{"id":"affected-users","type":"USER_GROUP","label":"Affected users","status":"ACTIVE","failedRequests":null,"count":2},{"id":"upstream-bb7308098f","type":"UPSTREAM_DEPENDENCY","label":"loan-service","status":"ACTIVE","failedRequests":3,"count":null}],"edges":[{"source":"integration-c14aab60e9","target":"api-9ac9c8d173","relationship":"AFFECTED_ENDPOINT","confidence":"CONFIRMED","evidence":["The endpoint and integration were observed in the same correlated request logs."]},{"source":"api-9ac9c8d173","target":"error-ab80218a0e47f3ba","relationship":"OBSERVED_ERROR","confidence":"CONFIRMED","evidence":["The error signature was observed on this endpoint in correlated request logs."]},{"source":"error-ab80218a0e47f3ba","target":"affected-users","relationship":"AFFECTED_USERS","confidence":"CONFIRMED","evidence":["Pseudonymized user identifiers co-occurred with matching failed requests."]},{"source":"integration-c14aab60e9","target":"upstream-bb7308098f","relationship":"UPSTREAM_DEPENDENCY","confidence":"SUSPECTED","evidence":["An upstream identifier co-occurred with the integration; causality is not established."]}]},"timeline":[{"timestamp":"2026-12-27T15:50:00+00:00","requestId":"loan-1","userId":"user-366298abcb23","endpoint":"/api/application/:id","method":"POST","status":500,"failureStatus":500,"message":"com.example.TimeoutException: upstream=loan-service timed out","exception":"com.example.TimeoutException","fingerprint":"FP-AB80218A0E47F3BA","failed":true,"window":"PREVIOUS"},{"timestamp":"2026-12-27T16:02:00+00:00","requestId":"loan-2","userId":"user-366298abcb23","endpoint":"/api/application/:id","method":"POST","status":500,"failureStatus":500,"message":"com.example.TimeoutException: upstream=loan-service timed out","exception":"com.example.TimeoutException","fingerprint":"FP-AB80218A0E47F3BA","failed":true,"window":"CURRENT"},{"timestamp":"2026-12-27T16:06:00+00:00","requestId":"loan-3","userId":"user-ee7061743550","endpoint":"/api/application/:id","method":"POST","status":500,"failureStatus":500,"message":"com.example.TimeoutException: upstream=loan-service timed out","exception":"com.example.TimeoutException","fingerprint":"FP-AB80218A0E47F3BA","failed":true,"window":"CURRENT"},{"timestamp":"2026-12-27T16:10:00+00:00","requestId":"loan-4","userId":"user-366298abcb23","endpoint":"/api/application/:id","method":"POST","status":500,"failureStatus":500,"message":"com.example.TimeoutException: upstream=loan-service timed out","exception":"com.example.TimeoutException","fingerprint":"FP-AB80218A0E47F3BA","failed":true,"window":"CURRENT"}],"correlationEvidence":[{"fingerprint":"FP-AB80218A0E47F3BA","incidentId":null,"relationship":"MATCHING_ERROR_FINGERPRINT","confidence":"CONFIRMED","explanation":"Requests share a fingerprint built from error category, exception, upstream/integration evidence, and normalized message."},{"fingerprint":null,"incidentId":"BR-C78C6942E2B7","relationship":"SHARED_DEPENDENCY","confidence":"SUSPECTED","explanation":"Both failures name upstream loan-service. Shared dependency does not establish a common cause."}],"recommendedActions":["Check connectivity and timeout evidence for the affected dependency."],"warnings":["Successful-request evidence was insufficient to confirm recovery."]}
```

## Incident logs

```json
{"incidentId":"BR-E77C2B6A8A0D","environment":"uat","offset":0,"limit":1,"returnedEntries":1,"totalEntries":16,"truncatedPossible":false,"entries":[{"timestamp":"2026-12-27T15:50:00+00:00","level":"INFO","logger":"example.Service","requestId":"loan-1","message":"REQ START | method=POST | uri=/api/application/:id"}]}
```

## Affected users

```json
{"incidentId":"BR-E77C2B6A8A0D","environment":"uat","offset":0,"limit":50,"totalUsers":2,"truncatedPossible":false,"users":[{"userId":"user-366298abcb23","failedRequests":2,"affectedEndpoints":["/api/application/:id"],"firstFailure":"2026-12-27T16:02:00+00:00","lastFailure":"2026-12-27T16:10:00+00:00","requestIds":["loan-2","loan-4"]},{"userId":"user-ee7061743550","failedRequests":1,"affectedEndpoints":["/api/application/:id"],"firstFailure":"2026-12-27T16:06:00+00:00","lastFailure":"2026-12-27T16:06:00+00:00","requestIds":["loan-3"]}]}
```

## API failure watchlist

`GET /blast-radius/api-failures?env=dev&window=1h` groups failed `REQ END`
records by normalized endpoint and method. The response is fixture-based and
sanitized:

```json
{
  "environment": "dev",
  "window": "1h",
  "generatedAt": "2026-12-28T11:00:00+00:00",
  "dataStatus": "AVAILABLE",
  "summary": {
    "totalApis": 1,
    "failedRequests": 2,
    "affectedUsers": 1,
    "observedAffectedUsers": 1,
    "affectedUsersComplete": true,
    "criticalApis": 0,
    "degradedApis": 1,
    "improvingApis": 0
  },
  "pagination": {
    "offset": 0,
    "limit": 50,
    "total": 1,
    "hasMore": false,
    "isExact": true
  },
  "apis": [
    {
      "apiId": "API-459CAA6D70FA0470",
      "method": "POST",
      "endpoint": "/loanApplication/:id/submit",
      "condition": "DEGRADED",
      "trend": "STABLE",
      "totalRequests": null,
      "failedRequests": 2,
      "failureRate": null,
      "failureRateAvailable": false,
      "affectedUsers": 1,
      "observedAffectedUsers": 1,
      "affectedUsersComplete": true,
      "conditionEvidenceComplete": true,
      "uniqueRequestIds": 2,
      "statusDistribution": {
        "502": 2
      },
      "firstSeen": "2026-12-28T10:35:00+00:00",
      "lastSeen": "2026-12-28T10:45:00+00:00",
      "observedDurationSeconds": 600,
      "trendData": {
        "direction": "STABLE",
        "currentFailures": 2,
        "previousFailures": 2,
        "changePercent": 0.0,
        "comparisonWindowSeconds": 3600
      },
      "sparkline": [
        {"timestamp": "2026-12-28T10:00:00+00:00", "count": 0},
        {"timestamp": "2026-12-28T10:10:00+00:00", "count": 0},
        {"timestamp": "2026-12-28T10:20:00+00:00", "count": 0},
        {"timestamp": "2026-12-28T10:30:00+00:00", "count": 1},
        {"timestamp": "2026-12-28T10:40:00+00:00", "count": 1},
        {"timestamp": "2026-12-28T10:50:00+00:00", "count": 0}
      ]
    }
  ],
  "warnings": []
}
```

Query parameters: `env` (`dev|uat|prod`), `window` (`15m|30m|1h|6h|24h`),
optional numeric HTTP `status`, optional HTTP `method`, optional `condition`
(`NORMAL|DEGRADED|CRITICAL|RESOLVED`), `sortBy` (`failures|rate|recent|trend`),
`offset` (default 0), and `limit` (default 50, maximum 200).

Failure volume and status distributions use deduplicated failed `REQ END`
records, not application `ERROR` lines. A stable API ID derives from its
normalized endpoint and method. Trend comparison uses adjacent equal windows;
a zero-failure baseline yields `UNKNOWN`, not `WORSENING`. Count thresholds reuse
the existing `BLAST_RADIUS_HIGH_*` and `BLAST_RADIUS_CRITICAL_*` settings;
the default 5xx degradation threshold is configurable with
`BLAST_RADIUS_API_DEGRADED_5XX_FAILURES`.
Failure rates are null unless both the failed and successful request samples
have complete request IDs and the queries and both window-coverage probes are
complete. Missing request IDs also make unique-request counts and/or user
counts unavailable. `observedAffectedUsers` is the identified lower bound;
`affectedUsers` remains null unless the unique-user total is complete.
`observedDurationSeconds` is the span between current-window failures (zero
for one observed failure), not the actual incident duration. Partial responses carry lower-bound API group data, but
mark summary totals and pagination totals inexact/null. `NO_DATA` is not a
healthy status.

API condition and trend are independent. Existing absolute critical failure
and affected-user thresholds remain, and the configured 5xx threshold can
degrade an API. A 4xx status or percentage by itself does not. When at least
five current-window 4xx requests are observed, the backend reuses the bounded
request-context query to classify correlated errors. Recognized authentication
and common input-validation errors are treated as expected; other application
or integration errors count as abnormal only when at least five unique
abnormal requests are present in a reliable sample of at least 20 requests and
make up at least 20% of that sample. Unclassified errors remain `UNKNOWN`
unless the abnormal evidence independently meets that threshold. Incomplete
context yields `UNKNOWN` and
`conditionEvidenceComplete: false`, not a normal/degraded guess.
The defaults are configurable with `BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURES`,
`BLAST_RADIUS_API_ABNORMAL_4XX_MIN_SAMPLE_REQUESTS`, and
`BLAST_RADIUS_API_ABNORMAL_4XX_MIN_FAILURE_RATE`.




## API failure detail and evidence examples

`impact.confirmedImpact.affectedApis` includes the selected API itself.
`confirmedRelatedApiCount` is related-only; the two counts are intentionally
separate. Request and correlation IDs in API failure evidence are opaque
keyed pseudonyms, not raw Loki values.

These six complete responses are generated from sanitized test fixtures. The API ID and pseudonymous user IDs are illustrative; no live or production telemetry is represented. Each request uses `env=dev&window=15m`. Detail, logs, and users require the configured request-investigation token.

### Detail with multiple evidence-linked related APIs

```json
{
  "environment": "dev",
  "window": "15m",
  "generatedAt": "2026-12-28T12:15:00+00:00",
  "dataStatus": "AVAILABLE",
  "api": {
    "apiId": "API-DC0019230A313733",
    "method": "POST",
    "endpoint": "/api/submit/:id",
    "condition": "DEGRADED",
    "trend": "UNKNOWN",
    "totalRequests": 3,
    "failedRequests": 2,
    "failureRate": 66.67,
    "failureRateAvailable": true,
    "affectedUsers": 2,
    "observedAffectedUsers": 2,
    "affectedUsersComplete": true,
    "conditionEvidenceComplete": true,
    "uniqueRequestIds": 2,
    "statusDistribution": {
      "500": 1,
      "504": 1
    },
    "firstSeen": "2026-12-28T12:12:00+00:00",
    "lastSeen": "2026-12-28T12:13:00+00:00",
    "observedDurationSeconds": 60,
    "trendData": {
      "direction": "UNKNOWN",
      "currentFailures": 2,
      "previousFailures": 0,
      "changePercent": null,
      "comparisonWindowSeconds": 900
    },
    "sparkline": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:02:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:07:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "count": 1
      },
      {
        "timestamp": "2026-12-28T12:12:30+00:00",
        "count": 1
      }
    ]
  },
  "statusDistribution": [
    {
      "status": 500,
      "count": 1,
      "percentage": 50.0
    },
    {
      "status": 504,
      "count": 1,
      "percentage": 50.0
    }
  ],
  "statusDistributionComplete": true,
  "fingerprints": [
    {
      "fingerprintId": "FP-F0B03FB30BC2CB35",
      "exceptionTypes": [
        "com.example.TimeoutException"
      ],
      "normalizedMessage": "com.example.timeoutexception: upstream=esign requestid=<request> timed out token=[redacted]",
      "errorCategory": "NETWORK",
      "statusCodes": [
        500,
        504
      ],
      "occurrenceCount": 3,
      "failedRequests": 2,
      "affectedUsers": 2,
      "observedAffectedUsers": 2,
      "affectedUsersComplete": true,
      "evidenceComplete": true,
      "firstObserved": "2026-12-28T12:12:00+00:00",
      "lastObserved": "2026-12-28T12:13:00+00:00",
      "upstreamDependencies": [
        "esign"
      ]
    },
    {
      "fingerprintId": "FP-BC1F77C6178879E3",
      "exceptionTypes": [
        "com.example.ValidationException"
      ],
      "normalizedMessage": "com.example.validationexception: validation rejected",
      "errorCategory": "VENDOR",
      "statusCodes": [
        500
      ],
      "occurrenceCount": 1,
      "failedRequests": 1,
      "affectedUsers": 1,
      "observedAffectedUsers": 1,
      "affectedUsersComplete": true,
      "evidenceComplete": true,
      "firstObserved": "2026-12-28T12:12:20+00:00",
      "lastObserved": "2026-12-28T12:12:20+00:00",
      "upstreamDependencies": []
    }
  ],
  "fingerprintsTruncated": false,
  "timeline": {
    "bucketIntervalSeconds": 60,
    "isComplete": true,
    "buckets": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:01:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:02:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:03:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:04:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:06:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:07:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:08:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:09:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:11:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:12:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 0,
        "isObserved": true,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:13:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 1,
        "isObserved": true,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:14:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      }
    ]
  },
  "relatedApis": [
    {
      "apiId": "API-18E537200B8297A5",
      "method": "GET",
      "endpoint": "/api/status",
      "failedRequests": 1,
      "affectedUsers": 1,
      "condition": "DEGRADED",
      "trend": "UNKNOWN",
      "relationship": "SHARED_UPSTREAM_DEPENDENCY",
      "confidence": "CONFIRMED",
      "sharedFingerprints": [
        "FP-F0B03FB30BC2CB35"
      ],
      "sharedDependencies": [
        "esign"
      ],
      "sharedIntegrations": [],
      "sharedCorrelationIds": [
        "CORR-96FBEFE89093"
      ],
      "sharedRequestIds": [
        "REQ-D0B6B951D313"
      ],
      "relationships": [
        "SHARED_UPSTREAM_DEPENDENCY",
        "SHARED_ERROR_FINGERPRINT",
        "SHARED_CORRELATION_ID",
        "SHARED_REQUEST_ID"
      ],
      "evidenceTruncated": false,
      "evidence": [
        {
          "type": "UPSTREAM_DEPENDENCY",
          "value": "esign"
        },
        {
          "type": "ERROR_FINGERPRINT",
          "value": "FP-F0B03FB30BC2CB35"
        },
        {
          "type": "CORRELATION_ID",
          "value": "CORR-96FBEFE89093"
        },
        {
          "type": "REQUEST_ID",
          "value": "REQ-D0B6B951D313"
        }
      ]
    },
    {
      "apiId": "API-F3A304741CA22EE8",
      "method": "GET",
      "endpoint": "/api/health",
      "failedRequests": 1,
      "affectedUsers": 1,
      "condition": "DEGRADED",
      "trend": "UNKNOWN",
      "relationship": "SHARED_UPSTREAM_DEPENDENCY",
      "confidence": "CONFIRMED",
      "sharedFingerprints": [
        "FP-F0B03FB30BC2CB35"
      ],
      "sharedDependencies": [
        "esign"
      ],
      "sharedIntegrations": [],
      "sharedCorrelationIds": [
        "CORR-96FBEFE89093"
      ],
      "sharedRequestIds": [],
      "relationships": [
        "SHARED_UPSTREAM_DEPENDENCY",
        "SHARED_ERROR_FINGERPRINT",
        "SHARED_CORRELATION_ID"
      ],
      "evidenceTruncated": false,
      "evidence": [
        {
          "type": "UPSTREAM_DEPENDENCY",
          "value": "esign"
        },
        {
          "type": "ERROR_FINGERPRINT",
          "value": "FP-F0B03FB30BC2CB35"
        },
        {
          "type": "CORRELATION_ID",
          "value": "CORR-96FBEFE89093"
        }
      ]
    }
  ],
  "relatedApisTruncated": false,
  "impact": {
    "directlyAffectedApiCount": 1,
    "confirmedRelatedApiCount": 2,
    "suspectedRelatedApiCount": 0,
    "uniqueFailedRequests": 4,
    "uniqueAffectedUsers": 2,
    "observedAffectedUsers": 2,
    "affectedUsersComplete": true,
    "distinctErrorFingerprints": 2,
    "identifiedUpstreamDependencies": [
      "esign"
    ],
    "confirmedImpact": {
      "affectedApis": 3,
      "uniqueFailedRequests": 4,
      "uniqueAffectedUsers": 2,
      "observedAffectedUsers": 2,
      "affectedUsersComplete": true
    },
    "suspectedImpact": {
      "affectedApis": 0,
      "uniqueFailedRequests": 0,
      "uniqueAffectedUsers": 0,
      "observedAffectedUsers": 0,
      "affectedUsersComplete": true
    },
    "isComplete": true
  },
  "graph": {
    "rootNodeId": "API-DC0019230A313733",
    "nodes": [
      {
        "id": "API-DC0019230A313733",
        "type": "API",
        "label": "POST /api/submit/:id",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733",
          "method": "POST",
          "endpoint": "/api/submit/:id"
        }
      },
      {
        "id": "FP-BC1F77C6178879E3",
        "type": "ERROR_SIGNATURE",
        "label": "ValidationException",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "fingerprintId": "FP-BC1F77C6178879E3",
          "occurrenceCount": 1,
          "normalizedMessage": "com.example.validationexception: validation rejected",
          "exceptionTypes": [
            "com.example.ValidationException"
          ],
          "errorCategory": "VENDOR",
          "statusCodes": [
            500
          ]
        }
      },
      {
        "id": "FP-F0B03FB30BC2CB35",
        "type": "ERROR_SIGNATURE",
        "label": "TimeoutException",
        "condition": null,
        "trend": null,
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "fingerprintId": "FP-F0B03FB30BC2CB35",
          "occurrenceCount": 3,
          "normalizedMessage": "com.example.timeoutexception: upstream=esign requestid=<request> timed out token=[redacted]",
          "exceptionTypes": [
            "com.example.TimeoutException"
          ],
          "errorCategory": "NETWORK",
          "statusCodes": [
            500,
            504
          ]
        }
      },
      {
        "id": "HTTP-500",
        "type": "HTTP_STATUS",
        "label": "HTTP 500",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 500
        }
      },
      {
        "id": "HTTP-504",
        "type": "HTTP_STATUS",
        "label": "HTTP 504",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 504
        }
      },
      {
        "id": "RELATED-API-18E537200B8297A5",
        "type": "RELATED_API",
        "label": "GET /api/status",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "apiId": "API-18E537200B8297A5",
          "method": "GET",
          "endpoint": "/api/status"
        }
      },
      {
        "id": "RELATED-API-F3A304741CA22EE8",
        "type": "RELATED_API",
        "label": "GET /api/health",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "apiId": "API-F3A304741CA22EE8",
          "method": "GET",
          "endpoint": "/api/health"
        }
      },
      {
        "id": "UPSTREAM-008177bebac1",
        "type": "UPSTREAM_DEPENDENCY",
        "label": "esign",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": null,
        "metadata": {
          "dependency": "esign"
        }
      },
      {
        "id": "USER-GROUP-828e06adaefc",
        "type": "USER_GROUP",
        "label": "Affected users",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733"
        }
      }
    ],
    "edges": [
      {
        "id": "EDGE-ebdf00385cdc",
        "source": "API-DC0019230A313733",
        "target": "FP-BC1F77C6178879E3",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-BC1F77C6178879E3"
          }
        ]
      },
      {
        "id": "EDGE-f245795288c2",
        "source": "API-DC0019230A313733",
        "target": "FP-F0B03FB30BC2CB35",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          }
        ]
      },
      {
        "id": "EDGE-e561da8ed642",
        "source": "API-DC0019230A313733",
        "target": "HTTP-500",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "500"
          }
        ]
      },
      {
        "id": "EDGE-cc99574d8b93",
        "source": "API-DC0019230A313733",
        "target": "HTTP-504",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "504"
          }
        ]
      },
      {
        "id": "EDGE-5a5f721c934c",
        "source": "API-DC0019230A313733",
        "target": "RELATED-API-18E537200B8297A5",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          },
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          },
          {
            "type": "CORRELATION_ID",
            "value": "CORR-96FBEFE89093"
          },
          {
            "type": "REQUEST_ID",
            "value": "REQ-D0B6B951D313"
          }
        ]
      },
      {
        "id": "EDGE-5f3c36630479",
        "source": "API-DC0019230A313733",
        "target": "RELATED-API-F3A304741CA22EE8",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          },
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          },
          {
            "type": "CORRELATION_ID",
            "value": "CORR-96FBEFE89093"
          }
        ]
      },
      {
        "id": "EDGE-2aa1f139f769",
        "source": "API-DC0019230A313733",
        "target": "UPSTREAM-008177bebac1",
        "relationship": "OBSERVED_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          }
        ]
      },
      {
        "id": "EDGE-5f691cde06f0",
        "source": "API-DC0019230A313733",
        "target": "USER-GROUP-828e06adaefc",
        "relationship": "OBSERVED_AFFECTED_USERS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "AFFECTED_USERS",
            "value": "2"
          }
        ]
      },
      {
        "id": "EDGE-3018d4f9dde7",
        "source": "RELATED-API-18E537200B8297A5",
        "target": "FP-F0B03FB30BC2CB35",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          }
        ]
      },
      {
        "id": "EDGE-b621f1f34ad2",
        "source": "RELATED-API-18E537200B8297A5",
        "target": "UPSTREAM-008177bebac1",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          }
        ]
      },
      {
        "id": "EDGE-f18e4515309e",
        "source": "RELATED-API-F3A304741CA22EE8",
        "target": "FP-F0B03FB30BC2CB35",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          }
        ]
      },
      {
        "id": "EDGE-af65c087942d",
        "source": "RELATED-API-F3A304741CA22EE8",
        "target": "UPSTREAM-008177bebac1",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          }
        ]
      }
    ],
    "omittedNodes": 0,
    "omittedEdges": 0,
    "truncated": false
  },
  "warnings": []
}
```

### Detail with no related APIs

```json
{
  "environment": "dev",
  "window": "15m",
  "generatedAt": "2026-12-28T12:15:00+00:00",
  "dataStatus": "AVAILABLE",
  "api": {
    "apiId": "API-DC0019230A313733",
    "method": "POST",
    "endpoint": "/api/submit/:id",
    "condition": "DEGRADED",
    "trend": "UNKNOWN",
    "totalRequests": 3,
    "failedRequests": 2,
    "failureRate": 66.67,
    "failureRateAvailable": true,
    "affectedUsers": 2,
    "uniqueRequestIds": 2,
    "statusDistribution": {
      "500": 1,
      "504": 1
    },
    "firstSeen": "2026-12-28T12:12:00+00:00",
    "lastSeen": "2026-12-28T12:13:00+00:00",
    "observedDurationSeconds": 60,
    "trendData": {
      "direction": "UNKNOWN",
      "currentFailures": 2,
      "previousFailures": 0,
      "changePercent": null,
      "comparisonWindowSeconds": 900
    },
    "sparkline": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:02:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:07:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "count": 1
      },
      {
        "timestamp": "2026-12-28T12:12:30+00:00",
        "count": 1
      }
    ]
  },
  "statusDistribution": [
    {
      "status": 500,
      "count": 1,
      "percentage": 50.0
    },
    {
      "status": 504,
      "count": 1,
      "percentage": 50.0
    }
  ],
  "statusDistributionComplete": true,
  "fingerprints": [
    {
      "fingerprintId": "FP-8CE81546F0F7E402",
      "exceptionTypes": [
        "com.example.TimeoutException"
      ],
      "normalizedMessage": "com.example.timeoutexception: upstream=submit-service requestid=<request> timed out token=[redacted]",
      "errorCategory": "NETWORK",
      "statusCodes": [
        500,
        504
      ],
      "occurrenceCount": 3,
      "failedRequests": 2,
      "affectedUsers": 2,
      "firstObserved": "2026-12-28T12:12:00+00:00",
      "lastObserved": "2026-12-28T12:13:00+00:00",
      "upstreamDependencies": [
        "submit-service"
      ]
    },
    {
      "fingerprintId": "FP-78CD14C75540701E",
      "exceptionTypes": [
        "com.example.ValidationException"
      ],
      "normalizedMessage": "com.example.validationexception: validation rejected",
      "errorCategory": "VENDOR",
      "statusCodes": [
        500
      ],
      "occurrenceCount": 1,
      "failedRequests": 1,
      "affectedUsers": 1,
      "firstObserved": "2026-12-28T12:12:20+00:00",
      "lastObserved": "2026-12-28T12:12:20+00:00",
      "upstreamDependencies": []
    }
  ],
  "fingerprintsTruncated": false,
  "timeline": {
    "bucketIntervalSeconds": 60,
    "isComplete": true,
    "buckets": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:01:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:02:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:03:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:04:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:06:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:07:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:08:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:09:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:11:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:12:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 0,
        "isObserved": true,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:13:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 1,
        "isObserved": true,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:14:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      }
    ]
  },
  "relatedApis": [],
  "relatedApisTruncated": false,
  "impact": {
    "directlyAffectedApiCount": 1,
    "confirmedRelatedApiCount": 0,
    "suspectedRelatedApiCount": 0,
    "uniqueFailedRequests": 2,
    "uniqueAffectedUsers": 2,
    "distinctErrorFingerprints": 2,
    "identifiedUpstreamDependencies": [
      "submit-service"
    ],
    "confirmedImpact": {
      "affectedApis": 1,
      "uniqueFailedRequests": 2,
      "uniqueAffectedUsers": 2
    },
    "suspectedImpact": {
      "affectedApis": 0,
      "uniqueFailedRequests": 0,
      "uniqueAffectedUsers": 0
    },
    "isComplete": true
  },
  "graph": {
    "rootNodeId": "API-DC0019230A313733",
    "nodes": [
      {
        "id": "API-DC0019230A313733",
        "type": "API",
        "label": "POST /api/submit/:id",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733",
          "method": "POST",
          "endpoint": "/api/submit/:id"
        }
      },
      {
        "id": "FP-78CD14C75540701E",
        "type": "ERROR_SIGNATURE",
        "label": "com.example.validationexception: validation rejected",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "fingerprintId": "FP-78CD14C75540701E",
          "occurrenceCount": 1,
          "statusCodes": [
            500
          ]
        }
      },
      {
        "id": "FP-8CE81546F0F7E402",
        "type": "ERROR_SIGNATURE",
        "label": "com.example.timeoutexception: upstream=submit-service requestid=<request> timed out token=[redacted]",
        "condition": null,
        "trend": null,
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "fingerprintId": "FP-8CE81546F0F7E402",
          "occurrenceCount": 3,
          "statusCodes": [
            500,
            504
          ]
        }
      },
      {
        "id": "HTTP-500",
        "type": "HTTP_STATUS",
        "label": "HTTP 500",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 500
        }
      },
      {
        "id": "HTTP-504",
        "type": "HTTP_STATUS",
        "label": "HTTP 504",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 504
        }
      },
      {
        "id": "UPSTREAM-0086264b9e6e",
        "type": "UPSTREAM_DEPENDENCY",
        "label": "submit-service",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": null,
        "metadata": {
          "dependency": "submit-service"
        }
      },
      {
        "id": "USER-GROUP-828e06adaefc",
        "type": "USER_GROUP",
        "label": "Affected users",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733"
        }
      }
    ],
    "edges": [
      {
        "id": "EDGE-6f7b0bd97726",
        "source": "API-DC0019230A313733",
        "target": "FP-78CD14C75540701E",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-78CD14C75540701E"
          }
        ]
      },
      {
        "id": "EDGE-e9427c397217",
        "source": "API-DC0019230A313733",
        "target": "FP-8CE81546F0F7E402",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-8CE81546F0F7E402"
          }
        ]
      },
      {
        "id": "EDGE-e561da8ed642",
        "source": "API-DC0019230A313733",
        "target": "HTTP-500",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "500"
          }
        ]
      },
      {
        "id": "EDGE-cc99574d8b93",
        "source": "API-DC0019230A313733",
        "target": "HTTP-504",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "504"
          }
        ]
      },
      {
        "id": "EDGE-4a262cc847ea",
        "source": "API-DC0019230A313733",
        "target": "UPSTREAM-0086264b9e6e",
        "relationship": "OBSERVED_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "submit-service"
          }
        ]
      },
      {
        "id": "EDGE-5f691cde06f0",
        "source": "API-DC0019230A313733",
        "target": "USER-GROUP-828e06adaefc",
        "relationship": "OBSERVED_AFFECTED_USERS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "AFFECTED_USERS",
            "value": "2"
          }
        ]
      }
    ],
    "omittedNodes": 0,
    "omittedEdges": 0,
    "truncated": false
  },
  "warnings": []
}
```

### Detail with partial telemetry

```json
{
  "environment": "dev",
  "window": "15m",
  "generatedAt": "2026-12-28T12:15:00+00:00",
  "dataStatus": "PARTIAL",
  "api": {
    "apiId": "API-DC0019230A313733",
    "method": "POST",
    "endpoint": "/api/submit/:id",
    "condition": "UNKNOWN",
    "trend": "UNKNOWN",
    "totalRequests": null,
    "failedRequests": 2,
    "failureRate": null,
    "failureRateAvailable": false,
    "affectedUsers": 2,
    "uniqueRequestIds": 2,
    "statusDistribution": {
      "500": 1,
      "504": 1
    },
    "firstSeen": "2026-12-28T12:12:00+00:00",
    "lastSeen": "2026-12-28T12:13:00+00:00",
    "observedDurationSeconds": 60,
    "trendData": {
      "direction": "UNKNOWN",
      "currentFailures": 2,
      "previousFailures": 0,
      "changePercent": null,
      "comparisonWindowSeconds": 900
    },
    "sparkline": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:02:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:07:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "count": 1
      },
      {
        "timestamp": "2026-12-28T12:12:30+00:00",
        "count": 1
      }
    ]
  },
  "statusDistribution": [
    {
      "status": 500,
      "count": 1,
      "percentage": 50.0
    },
    {
      "status": 504,
      "count": 1,
      "percentage": 50.0
    }
  ],
  "statusDistributionComplete": false,
  "fingerprints": [
    {
      "fingerprintId": "FP-F0B03FB30BC2CB35",
      "exceptionTypes": [
        "com.example.TimeoutException"
      ],
      "normalizedMessage": "com.example.timeoutexception: upstream=esign requestid=<request> timed out token=[redacted]",
      "errorCategory": "NETWORK",
      "statusCodes": [
        500,
        504
      ],
      "occurrenceCount": 3,
      "failedRequests": 2,
      "affectedUsers": 2,
      "firstObserved": "2026-12-28T12:12:00+00:00",
      "lastObserved": "2026-12-28T12:13:00+00:00",
      "upstreamDependencies": [
        "esign"
      ]
    },
    {
      "fingerprintId": "FP-BC1F77C6178879E3",
      "exceptionTypes": [
        "com.example.ValidationException"
      ],
      "normalizedMessage": "com.example.validationexception: validation rejected",
      "errorCategory": "VENDOR",
      "statusCodes": [
        500
      ],
      "occurrenceCount": 1,
      "failedRequests": 1,
      "affectedUsers": 1,
      "firstObserved": "2026-12-28T12:12:20+00:00",
      "lastObserved": "2026-12-28T12:12:20+00:00",
      "upstreamDependencies": []
    }
  ],
  "fingerprintsTruncated": false,
  "timeline": {
    "bucketIntervalSeconds": 60,
    "isComplete": false,
    "buckets": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:01:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:02:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:03:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:04:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:06:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:07:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:08:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:09:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:11:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:12:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": null,
        "isObserved": true,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:13:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 1,
        "isObserved": true,
        "isExact": false
      },
      {
        "timestamp": "2026-12-28T12:14:00+00:00",
        "failedRequests": null,
        "clientErrorCount": null,
        "serverErrorCount": null,
        "successfulRequests": null,
        "isObserved": false,
        "isExact": false
      }
    ]
  },
  "relatedApis": [
    {
      "apiId": "API-18E537200B8297A5",
      "method": "GET",
      "endpoint": "/api/status",
      "failedRequests": 1,
      "affectedUsers": 1,
      "condition": "UNKNOWN",
      "trend": "UNKNOWN",
      "relationship": "SHARED_UPSTREAM_DEPENDENCY",
      "confidence": "CONFIRMED",
      "sharedFingerprints": [
        "FP-F0B03FB30BC2CB35"
      ],
      "sharedDependencies": [
        "esign"
      ],
      "sharedIntegrations": [],
      "sharedCorrelationIds": [
        "CORR-96FBEFE89093"
      ],
      "sharedRequestIds": [
        "REQ-D0B6B951D313"
      ],
      "relationships": [
        "SHARED_UPSTREAM_DEPENDENCY",
        "SHARED_ERROR_FINGERPRINT",
        "SHARED_CORRELATION_ID",
        "SHARED_REQUEST_ID"
      ],
      "evidenceTruncated": false,
      "evidence": [
        {
          "type": "UPSTREAM_DEPENDENCY",
          "value": "esign"
        },
        {
          "type": "ERROR_FINGERPRINT",
          "value": "FP-F0B03FB30BC2CB35"
        },
        {
          "type": "CORRELATION_ID",
          "value": "CORR-96FBEFE89093"
        },
        {
          "type": "REQUEST_ID",
          "value": "REQ-D0B6B951D313"
        }
      ]
    },
    {
      "apiId": "API-F3A304741CA22EE8",
      "method": "GET",
      "endpoint": "/api/health",
      "failedRequests": 1,
      "affectedUsers": 1,
      "condition": "UNKNOWN",
      "trend": "UNKNOWN",
      "relationship": "SHARED_UPSTREAM_DEPENDENCY",
      "confidence": "CONFIRMED",
      "sharedFingerprints": [
        "FP-F0B03FB30BC2CB35"
      ],
      "sharedDependencies": [
        "esign"
      ],
      "sharedIntegrations": [],
      "sharedCorrelationIds": [
        "CORR-96FBEFE89093"
      ],
      "sharedRequestIds": [],
      "relationships": [
        "SHARED_UPSTREAM_DEPENDENCY",
        "SHARED_ERROR_FINGERPRINT",
        "SHARED_CORRELATION_ID"
      ],
      "evidenceTruncated": false,
      "evidence": [
        {
          "type": "UPSTREAM_DEPENDENCY",
          "value": "esign"
        },
        {
          "type": "ERROR_FINGERPRINT",
          "value": "FP-F0B03FB30BC2CB35"
        },
        {
          "type": "CORRELATION_ID",
          "value": "CORR-96FBEFE89093"
        }
      ]
    }
  ],
  "relatedApisTruncated": false,
  "impact": {
    "directlyAffectedApiCount": 1,
    "confirmedRelatedApiCount": null,
    "suspectedRelatedApiCount": null,
    "uniqueFailedRequests": null,
    "uniqueAffectedUsers": null,
    "distinctErrorFingerprints": null,
    "identifiedUpstreamDependencies": [
      "esign"
    ],
    "confirmedImpact": {
      "affectedApis": null,
      "uniqueFailedRequests": null,
      "uniqueAffectedUsers": null
    },
    "suspectedImpact": {
      "affectedApis": null,
      "uniqueFailedRequests": null,
      "uniqueAffectedUsers": null
    },
    "isComplete": false
  },
  "graph": {
    "rootNodeId": "API-DC0019230A313733",
    "nodes": [
      {
        "id": "API-DC0019230A313733",
        "type": "API",
        "label": "POST /api/submit/:id",
        "condition": "UNKNOWN",
        "trend": "UNKNOWN",
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733",
          "method": "POST",
          "endpoint": "/api/submit/:id"
        }
      },
      {
        "id": "FP-BC1F77C6178879E3",
        "type": "ERROR_SIGNATURE",
        "label": "com.example.validationexception: validation rejected",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "fingerprintId": "FP-BC1F77C6178879E3",
          "occurrenceCount": 1,
          "statusCodes": [
            500
          ]
        }
      },
      {
        "id": "FP-F0B03FB30BC2CB35",
        "type": "ERROR_SIGNATURE",
        "label": "com.example.timeoutexception: upstream=esign requestid=<request> timed out token=[redacted]",
        "condition": null,
        "trend": null,
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "fingerprintId": "FP-F0B03FB30BC2CB35",
          "occurrenceCount": 3,
          "statusCodes": [
            500,
            504
          ]
        }
      },
      {
        "id": "HTTP-500",
        "type": "HTTP_STATUS",
        "label": "HTTP 500",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 500
        }
      },
      {
        "id": "HTTP-504",
        "type": "HTTP_STATUS",
        "label": "HTTP 504",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 504
        }
      },
      {
        "id": "RELATED-API-18E537200B8297A5",
        "type": "RELATED_API",
        "label": "GET /api/status",
        "condition": "UNKNOWN",
        "trend": "UNKNOWN",
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "apiId": "API-18E537200B8297A5",
          "method": "GET",
          "endpoint": "/api/status"
        }
      },
      {
        "id": "RELATED-API-F3A304741CA22EE8",
        "type": "RELATED_API",
        "label": "GET /api/health",
        "condition": "UNKNOWN",
        "trend": "UNKNOWN",
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "apiId": "API-F3A304741CA22EE8",
          "method": "GET",
          "endpoint": "/api/health"
        }
      },
      {
        "id": "UPSTREAM-008177bebac1",
        "type": "UPSTREAM_DEPENDENCY",
        "label": "esign",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": null,
        "metadata": {
          "dependency": "esign"
        }
      },
      {
        "id": "USER-GROUP-828e06adaefc",
        "type": "USER_GROUP",
        "label": "Affected users",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733"
        }
      }
    ],
    "edges": [
      {
        "id": "EDGE-ebdf00385cdc",
        "source": "API-DC0019230A313733",
        "target": "FP-BC1F77C6178879E3",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-BC1F77C6178879E3"
          }
        ]
      },
      {
        "id": "EDGE-f245795288c2",
        "source": "API-DC0019230A313733",
        "target": "FP-F0B03FB30BC2CB35",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          }
        ]
      },
      {
        "id": "EDGE-e561da8ed642",
        "source": "API-DC0019230A313733",
        "target": "HTTP-500",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "500"
          }
        ]
      },
      {
        "id": "EDGE-cc99574d8b93",
        "source": "API-DC0019230A313733",
        "target": "HTTP-504",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "504"
          }
        ]
      },
      {
        "id": "EDGE-5a5f721c934c",
        "source": "API-DC0019230A313733",
        "target": "RELATED-API-18E537200B8297A5",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          },
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          },
          {
            "type": "CORRELATION_ID",
            "value": "CORR-96FBEFE89093"
          },
          {
            "type": "REQUEST_ID",
            "value": "REQ-D0B6B951D313"
          }
        ]
      },
      {
        "id": "EDGE-5f3c36630479",
        "source": "API-DC0019230A313733",
        "target": "RELATED-API-F3A304741CA22EE8",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          },
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          },
          {
            "type": "CORRELATION_ID",
            "value": "CORR-96FBEFE89093"
          }
        ]
      },
      {
        "id": "EDGE-2aa1f139f769",
        "source": "API-DC0019230A313733",
        "target": "UPSTREAM-008177bebac1",
        "relationship": "OBSERVED_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          }
        ]
      },
      {
        "id": "EDGE-5f691cde06f0",
        "source": "API-DC0019230A313733",
        "target": "USER-GROUP-828e06adaefc",
        "relationship": "OBSERVED_AFFECTED_USERS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "AFFECTED_USERS",
            "value": "2"
          }
        ]
      },
      {
        "id": "EDGE-3018d4f9dde7",
        "source": "RELATED-API-18E537200B8297A5",
        "target": "FP-F0B03FB30BC2CB35",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          }
        ]
      },
      {
        "id": "EDGE-b621f1f34ad2",
        "source": "RELATED-API-18E537200B8297A5",
        "target": "UPSTREAM-008177bebac1",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          }
        ]
      },
      {
        "id": "EDGE-f18e4515309e",
        "source": "RELATED-API-F3A304741CA22EE8",
        "target": "FP-F0B03FB30BC2CB35",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F0B03FB30BC2CB35"
          }
        ]
      },
      {
        "id": "EDGE-af65c087942d",
        "source": "RELATED-API-F3A304741CA22EE8",
        "target": "UPSTREAM-008177bebac1",
        "relationship": "SHARED_UPSTREAM_DEPENDENCY",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "UPSTREAM_DEPENDENCY",
            "value": "esign"
          }
        ]
      }
    ],
    "omittedNodes": 0,
    "omittedEdges": 0,
    "truncated": false
  },
  "warnings": [
    "fixture data is partial"
  ]
}
```

### Detail with missing dependency information

```json
{
  "environment": "dev",
  "window": "15m",
  "generatedAt": "2026-12-28T12:15:00+00:00",
  "dataStatus": "AVAILABLE",
  "api": {
    "apiId": "API-DC0019230A313733",
    "method": "POST",
    "endpoint": "/api/submit/:id",
    "condition": "DEGRADED",
    "trend": "UNKNOWN",
    "totalRequests": 3,
    "failedRequests": 2,
    "failureRate": 66.67,
    "failureRateAvailable": true,
    "affectedUsers": 2,
    "uniqueRequestIds": 2,
    "statusDistribution": {
      "500": 1,
      "504": 1
    },
    "firstSeen": "2026-12-28T12:12:00+00:00",
    "lastSeen": "2026-12-28T12:13:00+00:00",
    "observedDurationSeconds": 60,
    "trendData": {
      "direction": "UNKNOWN",
      "currentFailures": 2,
      "previousFailures": 0,
      "changePercent": null,
      "comparisonWindowSeconds": 900
    },
    "sparkline": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:02:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:07:30+00:00",
        "count": 0
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "count": 1
      },
      {
        "timestamp": "2026-12-28T12:12:30+00:00",
        "count": 1
      }
    ]
  },
  "statusDistribution": [
    {
      "status": 500,
      "count": 1,
      "percentage": 50.0
    },
    {
      "status": 504,
      "count": 1,
      "percentage": 50.0
    }
  ],
  "statusDistributionComplete": true,
  "fingerprints": [
    {
      "fingerprintId": "FP-F107BA18BF450C81",
      "exceptionTypes": [
        "com.example.TimeoutException"
      ],
      "normalizedMessage": "com.example.timeoutexception: requestid=<request> timed out token=[redacted]",
      "errorCategory": "NETWORK",
      "statusCodes": [
        500,
        504
      ],
      "occurrenceCount": 3,
      "failedRequests": 2,
      "affectedUsers": 2,
      "firstObserved": "2026-12-28T12:12:00+00:00",
      "lastObserved": "2026-12-28T12:13:00+00:00",
      "upstreamDependencies": []
    },
    {
      "fingerprintId": "FP-820AFA5C530AB02E",
      "exceptionTypes": [
        "com.example.ValidationException"
      ],
      "normalizedMessage": "com.example.validationexception: validation rejected",
      "errorCategory": "APPLICATION",
      "statusCodes": [
        500
      ],
      "occurrenceCount": 1,
      "failedRequests": 1,
      "affectedUsers": 1,
      "firstObserved": "2026-12-28T12:12:20+00:00",
      "lastObserved": "2026-12-28T12:12:20+00:00",
      "upstreamDependencies": []
    }
  ],
  "fingerprintsTruncated": false,
  "timeline": {
    "bucketIntervalSeconds": 60,
    "isComplete": true,
    "buckets": [
      {
        "timestamp": "2026-12-28T12:00:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:01:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:02:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:03:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:04:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:05:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:06:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:07:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:08:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:09:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:10:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:11:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:12:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 0,
        "isObserved": true,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:13:00+00:00",
        "failedRequests": 1,
        "clientErrorCount": 0,
        "serverErrorCount": 1,
        "successfulRequests": 1,
        "isObserved": true,
        "isExact": true
      },
      {
        "timestamp": "2026-12-28T12:14:00+00:00",
        "failedRequests": 0,
        "clientErrorCount": 0,
        "serverErrorCount": 0,
        "successfulRequests": 0,
        "isObserved": false,
        "isExact": true
      }
    ]
  },
  "relatedApis": [
    {
      "apiId": "API-18E537200B8297A5",
      "method": "GET",
      "endpoint": "/api/status",
      "failedRequests": 1,
      "affectedUsers": 1,
      "condition": "DEGRADED",
      "trend": "UNKNOWN",
      "relationship": "SHARED_ERROR_FINGERPRINT",
      "confidence": "CONFIRMED",
      "sharedFingerprints": [
        "FP-F107BA18BF450C81"
      ],
      "sharedDependencies": [],
      "sharedIntegrations": [],
      "sharedCorrelationIds": [
        "CORR-96FBEFE89093"
      ],
      "sharedRequestIds": [
        "REQ-D0B6B951D313"
      ],
      "relationships": [
        "SHARED_ERROR_FINGERPRINT",
        "SHARED_CORRELATION_ID",
        "SHARED_REQUEST_ID"
      ],
      "evidenceTruncated": false,
      "evidence": [
        {
          "type": "ERROR_FINGERPRINT",
          "value": "FP-F107BA18BF450C81"
        },
        {
          "type": "CORRELATION_ID",
          "value": "CORR-96FBEFE89093"
        },
        {
          "type": "REQUEST_ID",
          "value": "REQ-D0B6B951D313"
        }
      ]
    },
    {
      "apiId": "API-F3A304741CA22EE8",
      "method": "GET",
      "endpoint": "/api/health",
      "failedRequests": 1,
      "affectedUsers": 1,
      "condition": "DEGRADED",
      "trend": "UNKNOWN",
      "relationship": "SHARED_ERROR_FINGERPRINT",
      "confidence": "CONFIRMED",
      "sharedFingerprints": [
        "FP-F107BA18BF450C81"
      ],
      "sharedDependencies": [],
      "sharedIntegrations": [],
      "sharedCorrelationIds": [
        "CORR-96FBEFE89093"
      ],
      "sharedRequestIds": [],
      "relationships": [
        "SHARED_ERROR_FINGERPRINT",
        "SHARED_CORRELATION_ID"
      ],
      "evidenceTruncated": false,
      "evidence": [
        {
          "type": "ERROR_FINGERPRINT",
          "value": "FP-F107BA18BF450C81"
        },
        {
          "type": "CORRELATION_ID",
          "value": "CORR-96FBEFE89093"
        }
      ]
    }
  ],
  "relatedApisTruncated": false,
  "impact": {
    "directlyAffectedApiCount": 1,
    "confirmedRelatedApiCount": 2,
    "suspectedRelatedApiCount": 0,
    "uniqueFailedRequests": 4,
    "uniqueAffectedUsers": 2,
    "distinctErrorFingerprints": 2,
    "identifiedUpstreamDependencies": [],
    "confirmedImpact": {
      "affectedApis": 3,
      "uniqueFailedRequests": 4,
      "uniqueAffectedUsers": 2
    },
    "suspectedImpact": {
      "affectedApis": 0,
      "uniqueFailedRequests": 0,
      "uniqueAffectedUsers": 0
    },
    "isComplete": true
  },
  "graph": {
    "rootNodeId": "API-DC0019230A313733",
    "nodes": [
      {
        "id": "API-DC0019230A313733",
        "type": "API",
        "label": "POST /api/submit/:id",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733",
          "method": "POST",
          "endpoint": "/api/submit/:id"
        }
      },
      {
        "id": "FP-820AFA5C530AB02E",
        "type": "ERROR_SIGNATURE",
        "label": "com.example.validationexception: validation rejected",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "fingerprintId": "FP-820AFA5C530AB02E",
          "occurrenceCount": 1,
          "statusCodes": [
            500
          ]
        }
      },
      {
        "id": "FP-F107BA18BF450C81",
        "type": "ERROR_SIGNATURE",
        "label": "com.example.timeoutexception: requestid=<request> timed out token=[redacted]",
        "condition": null,
        "trend": null,
        "failedRequests": 2,
        "affectedUsers": 2,
        "metadata": {
          "fingerprintId": "FP-F107BA18BF450C81",
          "occurrenceCount": 3,
          "statusCodes": [
            500,
            504
          ]
        }
      },
      {
        "id": "HTTP-500",
        "type": "HTTP_STATUS",
        "label": "HTTP 500",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 500
        }
      },
      {
        "id": "HTTP-504",
        "type": "HTTP_STATUS",
        "label": "HTTP 504",
        "condition": null,
        "trend": null,
        "failedRequests": 1,
        "affectedUsers": null,
        "metadata": {
          "status": 504
        }
      },
      {
        "id": "RELATED-API-18E537200B8297A5",
        "type": "RELATED_API",
        "label": "GET /api/status",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "apiId": "API-18E537200B8297A5",
          "method": "GET",
          "endpoint": "/api/status"
        }
      },
      {
        "id": "RELATED-API-F3A304741CA22EE8",
        "type": "RELATED_API",
        "label": "GET /api/health",
        "condition": "DEGRADED",
        "trend": "UNKNOWN",
        "failedRequests": 1,
        "affectedUsers": 1,
        "metadata": {
          "apiId": "API-F3A304741CA22EE8",
          "method": "GET",
          "endpoint": "/api/health"
        }
      },
      {
        "id": "USER-GROUP-828e06adaefc",
        "type": "USER_GROUP",
        "label": "Affected users",
        "condition": null,
        "trend": null,
        "failedRequests": null,
        "affectedUsers": 2,
        "metadata": {
          "apiId": "API-DC0019230A313733"
        }
      }
    ],
    "edges": [
      {
        "id": "EDGE-19b3010e9f36",
        "source": "API-DC0019230A313733",
        "target": "FP-820AFA5C530AB02E",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-820AFA5C530AB02E"
          }
        ]
      },
      {
        "id": "EDGE-0b65f2cd3636",
        "source": "API-DC0019230A313733",
        "target": "FP-F107BA18BF450C81",
        "relationship": "OBSERVED_ERROR_SIGNATURE",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F107BA18BF450C81"
          }
        ]
      },
      {
        "id": "EDGE-e561da8ed642",
        "source": "API-DC0019230A313733",
        "target": "HTTP-500",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "500"
          }
        ]
      },
      {
        "id": "EDGE-cc99574d8b93",
        "source": "API-DC0019230A313733",
        "target": "HTTP-504",
        "relationship": "OBSERVED_HTTP_STATUS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "HTTP_STATUS",
            "value": "504"
          }
        ]
      },
      {
        "id": "EDGE-fcf3b4d5113f",
        "source": "API-DC0019230A313733",
        "target": "RELATED-API-18E537200B8297A5",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F107BA18BF450C81"
          },
          {
            "type": "CORRELATION_ID",
            "value": "CORR-96FBEFE89093"
          },
          {
            "type": "REQUEST_ID",
            "value": "REQ-D0B6B951D313"
          }
        ]
      },
      {
        "id": "EDGE-98e715b44bbf",
        "source": "API-DC0019230A313733",
        "target": "RELATED-API-F3A304741CA22EE8",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F107BA18BF450C81"
          },
          {
            "type": "CORRELATION_ID",
            "value": "CORR-96FBEFE89093"
          }
        ]
      },
      {
        "id": "EDGE-5f691cde06f0",
        "source": "API-DC0019230A313733",
        "target": "USER-GROUP-828e06adaefc",
        "relationship": "OBSERVED_AFFECTED_USERS",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "AFFECTED_USERS",
            "value": "2"
          }
        ]
      },
      {
        "id": "EDGE-6dd09e6ce91c",
        "source": "RELATED-API-18E537200B8297A5",
        "target": "FP-F107BA18BF450C81",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F107BA18BF450C81"
          }
        ]
      },
      {
        "id": "EDGE-c1f720fc37eb",
        "source": "RELATED-API-F3A304741CA22EE8",
        "target": "FP-F107BA18BF450C81",
        "relationship": "SHARED_ERROR_FINGERPRINT",
        "confidence": "CONFIRMED",
        "evidence": [
          {
            "type": "ERROR_FINGERPRINT",
            "value": "FP-F107BA18BF450C81"
          }
        ]
      }
    ],
    "omittedNodes": 0,
    "omittedEdges": 0,
    "truncated": false
  },
  "warnings": [
    "No explicit upstream dependency was present in correlated request logs."
  ]
}
```

### Sanitized API failure logs

```json
{
  "apiId": "API-DC0019230A313733",
  "environment": "dev",
  "window": "15m",
  "offset": 0,
  "limit": 3,
  "totalEntries": 7,
  "returnedEntries": 3,
  "isExact": true,
  "dataStatus": "AVAILABLE",
  "entries": [
    {
      "timestamp": "2026-12-28T12:12:00+00:00",
      "level": "INFO",
      "requestId": "root-1",
      "method": "POST",
      "endpoint": "/api/submit/:id",
      "status": 500,
      "exceptionType": null,
      "fingerprint": null,
      "message": "req end | method=post | uri=/api/submit/:id | status=500"
    },
    {
      "timestamp": "2026-12-28T12:12:00+00:00",
      "level": "ERROR",
      "requestId": "root-1",
      "method": "POST",
      "endpoint": "/api/submit/:id",
      "status": 500,
      "exceptionType": "com.example.TimeoutException",
      "fingerprint": "FP-F0B03FB30BC2CB35",
      "message": "com.example.timeoutexception: upstream=esign requestid=<request> timed out token=[redacted]"
    },
    {
      "timestamp": "2026-12-28T12:12:10+00:00",
      "level": "ERROR",
      "requestId": "root-1",
      "method": "POST",
      "endpoint": "/api/submit/:id",
      "status": 500,
      "exceptionType": "com.example.TimeoutException",
      "fingerprint": "FP-F0B03FB30BC2CB35",
      "message": "com.example.timeoutexception: upstream=esign requestid=<request> timed out token=[redacted]"
    }
  ],
  "warnings": []
}
```

### Pseudonymous affected users

```json
{
  "apiId": "API-DC0019230A313733",
  "environment": "dev",
  "window": "15m",
  "dataStatus": "AVAILABLE",
  "offset": 0,
  "limit": 10,
  "totalUsers": 2,
  "isExact": true,
  "users": [
    {
      "userId": "user-63ed69b1d03c",
      "failedRequests": 1,
      "statusDistribution": {
        "500": 1
      },
      "firstFailure": "2026-12-28T12:12:00+00:00",
      "lastFailure": "2026-12-28T12:12:00+00:00",
      "requestIds": [
        "root-1"
      ]
    },
    {
      "userId": "user-80ed7fb78f9b",
      "failedRequests": 1,
      "statusDistribution": {
        "504": 1
      },
      "firstFailure": "2026-12-28T12:13:00+00:00",
      "lastFailure": "2026-12-28T12:13:00+00:00",
      "requestIds": [
        "root-2"
      ]
    }
  ],
  "warnings": []
}
```
