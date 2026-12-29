from typing import Any, Literal

from pydantic import BaseModel, Field


Severity = Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]
Lifecycle = Literal["DETECTED", "ACTIVE", "RECOVERING", "RESOLVED", "UNKNOWN"]
TrendDirection = Literal["EXPANDING", "STABLE", "CONTRACTING", "UNKNOWN"]
Category = Literal[
    "VENDOR", "APPLICATION", "AUTHENTICATION", "NETWORK", "DATABASE", "UNKNOWN"
]


class Briefing(BaseModel):
    summary: str
    primaryConcern: str | None
    assessment: str
    recommendedAction: str


class OverviewMetrics(BaseModel):
    activeIncidents: int | None
    affectedApis: int | None
    affectedUsers: int | None
    expandingIncidents: int | None
    recoveringIncidents: int | None


class Trend(BaseModel):
    direction: TrendDirection
    changePercent: float | None
    comparisonWindowSeconds: int
    metric: Literal["FAILURE_VOLUME"]


class SparklinePoint(BaseModel):
    timestamp: str
    count: int


class IncidentSummary(BaseModel):
    incidentId: str
    integration: str | None
    serviceName: str | None
    category: Category
    severity: Severity
    status: Lifecycle
    dominantError: str
    firstSeen: str
    lastSeen: str
    durationSeconds: int
    failedRequests: int
    affectedApis: int | None
    affectedUsers: int | None
    trend: Trend
    sparkline: list[SparklinePoint]


class OverviewResponse(BaseModel):
    environment: str
    window: str
    generatedAt: str
    dataStatus: Literal["AVAILABLE", "NO_DATA", "PARTIAL", "UNAVAILABLE"]
    operationalStatus: Literal["OPERATIONAL", "DEGRADED", "UNKNOWN"]
    briefing: Briefing
    metrics: OverviewMetrics
    incidents: list[IncidentSummary]
    warnings: list[str]


class Classification(BaseModel):
    category: Category
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    evidence: list[str]


class GraphNode(BaseModel):
    id: str
    type: Literal[
        "INTEGRATION", "API", "ERROR_SIGNATURE", "USER_GROUP", "UPSTREAM_DEPENDENCY"
    ]
    label: str
    status: Lifecycle
    failedRequests: int | None = None
    count: int | None = None


class GraphEdge(BaseModel):
    source: str
    target: str
    relationship: str
    confidence: Literal["CONFIRMED", "SUSPECTED"]
    evidence: list[str]


class IncidentGraph(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class FingerprintInfo(BaseModel):
    fingerprint: str
    label: str
    failedRequests: int


class EndpointImpact(BaseModel):
    endpoint: str
    failedRequests: int


class IncidentImpact(BaseModel):
    failedRequests: int
    affectedApis: int | None
    affectedUsers: int | None
    firstSeen: str
    lastSeen: str
    durationSeconds: int
    relatedIntegrations: list[str]
    affectedLeads: list[str] | None


class TimelineEvent(BaseModel):
    timestamp: str
    requestId: str | None
    userId: str | None
    endpoint: str | None
    method: str | None
    status: int | None
    failureStatus: int | None
    message: str
    exception: str | None
    fingerprint: str
    failed: bool
    window: Literal["CURRENT", "PREVIOUS"]


class CorrelationEvidence(BaseModel):
    fingerprint: str | None = None
    incidentId: str | None = None
    relationship: str
    confidence: Literal["CONFIRMED", "SUSPECTED"]
    explanation: str


class LogEvidenceEntry(BaseModel):
    timestamp: str | None
    level: str | None
    logger: str | None
    requestId: str | None
    message: str


class IncidentDetails(BaseModel):
    incident: IncidentSummary
    classification: Classification
    fingerprints: list[FingerprintInfo]
    endpoints: list[EndpointImpact]
    impact: IncidentImpact
    recoveryEvidence: list[str]
    graph: IncidentGraph
    timeline: list[TimelineEvent]
    correlationEvidence: list[CorrelationEvidence]
    recommendedActions: list[str]
    warnings: list[str]


class LogEvidenceResponse(BaseModel):
    incidentId: str
    environment: str
    offset: int
    limit: int
    returnedEntries: int
    totalEntries: int
    truncatedPossible: bool
    entries: list[LogEvidenceEntry]


class AffectedUser(BaseModel):
    userId: str
    failedRequests: int
    affectedEndpoints: list[str]
    firstFailure: str
    lastFailure: str
    requestIds: list[str]


class AffectedUsersResponse(BaseModel):
    incidentId: str
    environment: str
    offset: int
    limit: int
    totalUsers: int | None
    truncatedPossible: bool
    users: list[AffectedUser]


ApiFailureCondition = Literal["NORMAL", "DEGRADED", "CRITICAL", "RESOLVED", "UNKNOWN"]
ApiFailureTrendDirection = Literal["WORSENING", "STABLE", "IMPROVING", "UNKNOWN"]


class ApiFailureTrend(BaseModel):
    direction: ApiFailureTrendDirection
    currentFailures: int
    previousFailures: int
    changePercent: float | None
    comparisonWindowSeconds: int


class ApiFailureSparklinePoint(BaseModel):
    timestamp: str
    count: int


class ApiFailureGroup(BaseModel):
    apiId: str
    method: str
    endpoint: str
    condition: ApiFailureCondition
    trend: ApiFailureTrendDirection
    totalRequests: int | None
    failedRequests: int
    failureRate: float | None
    failureRateAvailable: bool
    affectedUsers: int | None
    observedAffectedUsers: int = 0
    affectedUsersComplete: bool = False
    conditionEvidenceComplete: bool = False
    uniqueRequestIds: int | None
    statusDistribution: dict[str, int]
    firstSeen: str | None
    lastSeen: str | None
    observedDurationSeconds: int
    trendData: ApiFailureTrend
    sparkline: list[ApiFailureSparklinePoint]


class ApiFailureSummary(BaseModel):
    totalApis: int | None
    failedRequests: int | None
    affectedUsers: int | None
    observedAffectedUsers: int | None = None
    affectedUsersComplete: bool = False
    criticalApis: int | None
    degradedApis: int | None
    improvingApis: int | None


class ApiFailurePagination(BaseModel):
    offset: int
    limit: int
    total: int | None
    hasMore: bool | None
    isExact: bool


class ApiFailureWatchlistResponse(BaseModel):
    environment: str
    window: str
    generatedAt: str
    dataStatus: Literal["AVAILABLE", "PARTIAL", "NO_DATA", "UNAVAILABLE"]
    summary: ApiFailureSummary
    pagination: ApiFailurePagination
    apis: list[ApiFailureGroup]
    warnings: list[str]


class ApiStatusCount(BaseModel):
    status: int
    count: int
    percentage: float


class ApiErrorFingerprint(BaseModel):
    fingerprintId: str
    exceptionTypes: list[str]
    normalizedMessage: str
    errorCategory: str
    statusCodes: list[int]
    occurrenceCount: int
    failedRequests: int
    affectedUsers: int | None
    observedAffectedUsers: int = 0
    affectedUsersComplete: bool = False
    evidenceComplete: bool = False
    firstObserved: str
    lastObserved: str
    upstreamDependencies: list[str]


class ApiFailureTimelineBucket(BaseModel):
    timestamp: str
    failedRequests: int | None
    clientErrorCount: int | None
    serverErrorCount: int | None
    successfulRequests: int | None
    isObserved: bool
    isExact: bool


class ApiFailureTimeline(BaseModel):
    bucketIntervalSeconds: int
    isComplete: bool
    buckets: list[ApiFailureTimelineBucket]


ApiFailureRelationship = Literal[
    "SHARED_UPSTREAM_DEPENDENCY",
    "SHARED_ERROR_FINGERPRINT",
    "SHARED_CORRELATION_ID",
    "SHARED_REQUEST_ID",
    "SHARED_INTEGRATION",
]
EvidenceType = Literal[
    "UPSTREAM_DEPENDENCY",
    "ERROR_FINGERPRINT",
    "CORRELATION_ID",
    "REQUEST_ID",
    "INTEGRATION",
    "HTTP_STATUS",
    "AFFECTED_USERS",
]


class ApiRelationshipEvidence(BaseModel):
    type: EvidenceType
    value: str


class RelatedApiFailure(BaseModel):
    apiId: str
    method: str
    endpoint: str
    failedRequests: int
    affectedUsers: int | None
    condition: ApiFailureCondition
    trend: ApiFailureTrendDirection
    relationship: ApiFailureRelationship
    confidence: Literal["CONFIRMED", "SUSPECTED"]
    sharedFingerprints: list[str]
    sharedDependencies: list[str]
    sharedIntegrations: list[str]
    sharedCorrelationIds: list[str]
    sharedRequestIds: list[str]
    relationships: list[ApiFailureRelationship]
    evidenceTruncated: bool
    evidence: list[ApiRelationshipEvidence]


class ApiImpactEstimate(BaseModel):
    affectedApis: int | None
    uniqueFailedRequests: int | None
    uniqueAffectedUsers: int | None
    observedAffectedUsers: int | None = None
    affectedUsersComplete: bool = False


class ApiBlastRadiusImpact(BaseModel):
    directlyAffectedApiCount: int
    confirmedRelatedApiCount: int | None
    suspectedRelatedApiCount: int | None
    uniqueFailedRequests: int | None
    uniqueAffectedUsers: int | None
    observedAffectedUsers: int | None = None
    affectedUsersComplete: bool = False
    distinctErrorFingerprints: int | None
    identifiedUpstreamDependencies: list[str]
    confirmedImpact: ApiImpactEstimate
    suspectedImpact: ApiImpactEstimate
    isComplete: bool


GraphNodeType = Literal[
    "API",
    "RELATED_API",
    "ERROR_SIGNATURE",
    "HTTP_STATUS",
    "USER_GROUP",
    "UPSTREAM_DEPENDENCY",
    "INTEGRATION",
]


class ApiFailureGraphNode(BaseModel):
    id: str
    type: GraphNodeType
    label: str
    condition: ApiFailureCondition | None = None
    trend: ApiFailureTrendDirection | None = None
    failedRequests: int | None = None
    affectedUsers: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ApiFailureGraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship: str
    confidence: Literal["CONFIRMED", "SUSPECTED"]
    evidence: list[ApiRelationshipEvidence]


class ApiFailureGraph(BaseModel):
    rootNodeId: str
    nodes: list[ApiFailureGraphNode]
    edges: list[ApiFailureGraphEdge]
    omittedNodes: int
    omittedEdges: int
    truncated: bool


class ApiFailureDetailResponse(BaseModel):
    environment: str
    window: str
    generatedAt: str
    dataStatus: Literal["AVAILABLE", "PARTIAL", "NO_DATA", "UNAVAILABLE"]
    api: ApiFailureGroup
    statusDistribution: list[ApiStatusCount]
    statusDistributionComplete: bool
    fingerprints: list[ApiErrorFingerprint]
    fingerprintsTruncated: bool
    timeline: ApiFailureTimeline
    relatedApis: list[RelatedApiFailure]
    relatedApisTruncated: bool
    impact: ApiBlastRadiusImpact
    graph: ApiFailureGraph
    warnings: list[str]


class ApiFailureLogEntry(BaseModel):
    timestamp: str
    level: str | None
    requestId: str | None
    method: str | None
    endpoint: str | None
    status: int | None
    exceptionType: str | None
    fingerprint: str | None
    message: str


class ApiFailureLogsResponse(BaseModel):
    apiId: str
    environment: str
    window: str
    offset: int
    limit: int
    totalEntries: int | None
    returnedEntries: int
    isExact: bool
    dataStatus: Literal["AVAILABLE", "PARTIAL"]
    entries: list[ApiFailureLogEntry]
    warnings: list[str]


class ApiAffectedUser(BaseModel):
    userId: str
    failedRequests: int
    statusDistribution: dict[str, int]
    firstFailure: str
    lastFailure: str
    requestIds: list[str]


class ApiAffectedUsersResponse(BaseModel):
    apiId: str
    environment: str
    window: str
    dataStatus: Literal["AVAILABLE", "PARTIAL"]
    offset: int
    limit: int
    totalUsers: int | None
    isExact: bool
    users: list[ApiAffectedUser]
    warnings: list[str]
