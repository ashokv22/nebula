from typing import Literal

from pydantic import BaseModel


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
