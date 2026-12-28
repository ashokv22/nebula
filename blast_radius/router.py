from typing import Annotated, Literal

from fastapi import APIRouter, Header, Query

from blast_radius.schemas import (
    ApiAffectedUsersResponse,
    ApiFailureDetailResponse,
    ApiFailureLogsResponse,
    AffectedUsersResponse,
    ApiFailureWatchlistResponse,
    IncidentDetails,
    LogEvidenceResponse,
    OverviewResponse,
)
from blast_radius.api_detail import (
    api_failure_detail,
    api_failure_logs,
    api_failure_users,
)
from blast_radius.api_failures import api_failure_watchlist
from blast_radius.service import analyze, incident_details, incident_logs, incident_users
from core.security import authorize_request_investigation

router = APIRouter()
Environment = Literal["dev", "uat", "prod"]
Window = Literal["15m", "30m", "1h", "6h", "24h"]
ApiFailureCondition = Literal["NORMAL", "DEGRADED", "CRITICAL", "RESOLVED"]
ApiFailureSort = Literal["failures", "rate", "recent", "trend"]


@router.get(
    "/blast-radius/api-failures",
    response_model=ApiFailureWatchlistResponse,
)
async def blast_radius_api_failures(
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    status: Annotated[int | None, Query(ge=100, le=599)] = None,
    method: Annotated[str | None, Query(pattern=r"^[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]{0,31}$")] = None,
    condition: ApiFailureCondition | None = None,
    sort_by: Annotated[ApiFailureSort, Query(alias="sortBy")] = "failures",
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    return await api_failure_watchlist(
        environment, window, status, method, condition, sort_by, offset, limit
    )


@router.get(
    "/blast-radius/api-failures/{api_id}",
    response_model=ApiFailureDetailResponse,
)
async def blast_radius_api_failure_detail(
    api_id: str,
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    access_token: Annotated[
        str | None, Header(alias="X-Request-Investigation-Token")
    ] = None,
):
    authorize_request_investigation(access_token)
    return await api_failure_detail(api_id, environment, window)


@router.get(
    "/blast-radius/api-failures/{api_id}/logs",
    response_model=ApiFailureLogsResponse,
)
async def blast_radius_api_failure_logs(
    api_id: str,
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    fingerprint: Annotated[str | None, Query(max_length=32)] = None,
    status: Annotated[int | None, Query(ge=100, le=599)] = None,
    node_id: Annotated[str | None, Query(alias="nodeId", max_length=128)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    access_token: Annotated[
        str | None, Header(alias="X-Request-Investigation-Token")
    ] = None,
):
    authorize_request_investigation(access_token)
    return await api_failure_logs(
        api_id, environment, window, fingerprint, status, node_id, offset, limit
    )


@router.get(
    "/blast-radius/api-failures/{api_id}/users",
    response_model=ApiAffectedUsersResponse,
)
async def blast_radius_api_failure_users(
    api_id: str,
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    access_token: Annotated[
        str | None, Header(alias="X-Request-Investigation-Token")
    ] = None,
):
    authorize_request_investigation(access_token)
    return await api_failure_users(api_id, environment, window, offset, limit)


@router.get("/blast-radius/overview", response_model=OverviewResponse)
async def blast_radius_overview(
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
):
    analysis = await analyze(environment, window)
    return analysis["overview"]


@router.get(
    "/blast-radius/incidents/{incident_id}",
    response_model=IncidentDetails,
)
async def blast_radius_incident(
    incident_id: str,
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    access_token: Annotated[
        str | None, Header(alias="X-Request-Investigation-Token")
    ] = None,
):
    authorize_request_investigation(access_token)
    analysis = await analyze(environment, window)
    return incident_details(analysis, incident_id)


@router.get(
    "/blast-radius/incidents/{incident_id}/logs",
    response_model=LogEvidenceResponse,
)
async def blast_radius_incident_logs(
    incident_id: str,
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    node_id: Annotated[str | None, Query(alias="nodeId", max_length=128)] = None,
    fingerprint: Annotated[str | None, Query(max_length=32)] = None,
    endpoint: Annotated[str | None, Query(max_length=512)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    access_token: Annotated[
        str | None, Header(alias="X-Request-Investigation-Token")
    ] = None,
):
    authorize_request_investigation(access_token)
    analysis = await analyze(environment, window)
    return incident_logs(
        analysis, incident_id, node_id, fingerprint, endpoint, offset, limit
    )


@router.get(
    "/blast-radius/incidents/{incident_id}/users",
    response_model=AffectedUsersResponse,
)
async def blast_radius_incident_users(
    incident_id: str,
    environment: Annotated[Environment, Query(alias="env")] = "uat",
    window: Window = "1h",
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    access_token: Annotated[
        str | None, Header(alias="X-Request-Investigation-Token")
    ] = None,
):
    authorize_request_investigation(access_token)
    analysis = await analyze(environment, window)
    return incident_users(analysis, incident_id, offset, limit)
