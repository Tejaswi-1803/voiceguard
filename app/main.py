"""FastAPI routes for the VoiceGuard simulation."""

from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
import sqlite3
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.gateway import GatewayService, PolicyNameConflict
from app.schemas import (
    AuditEntry,
    AuditResponse,
    CallResponse,
    DecisionName,
    EventRequest,
    EventResponse,
    GatewayAction,
    GatewayAuditResponse,
    GatewayDirection,
    GatewayInspectRequest,
    GatewayInspectResponse,
    GatewayPolicy,
    GatewayPolicyCreate,
    GatewayPolicyUpdate,
    GatewaySeverity,
)
from app.service import EventService
from app.storage import DatabaseBusyError, Storage


def create_app(db_path: str | Path | None = None) -> FastAPI:
    storage = Storage(db_path)
    service = EventService(storage)
    gateway = GatewayService(storage)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        storage.initialize()
        yield

    application = FastAPI(
        title="VoiceGuard",
        description="Deterministic safety auditing for simulated voice-agent calls.",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.state.service = service
    application.state.gateway = gateway

    @application.exception_handler(DatabaseBusyError)
    async def database_busy_handler(
        _: Request, error: DatabaseBusyError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": str(error)},
            headers={"Retry-After": "1"},
        )

    @application.exception_handler(sqlite3.OperationalError)
    async def database_error_handler(
        _: Request, error: sqlite3.OperationalError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": f"Database operation failed: {error}"},
        )

    @application.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @application.post("/events", response_model=EventResponse)
    def post_event(event: EventRequest) -> EventResponse:
        return service.process_event(event)

    @application.get("/calls/{call_id}", response_model=CallResponse)
    def get_call(call_id: str) -> CallResponse:
        result = service.get_call(call_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Call not found.")
        return result

    @application.get("/audit", response_model=AuditResponse)
    def get_audit(
        call_id: str | None = None,
        decision: DecisionName | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> AuditResponse:
        rows = service.get_audit(call_id, decision, limit, offset)
        return AuditResponse(
            items=[AuditEntry.model_validate(dict(row)) for row in rows],
            limit=limit,
            offset=offset,
        )

    @application.get("/gateway/overview")
    def get_gateway_overview() -> dict[str, object]:
        return gateway.get_overview()

    @application.get("/gateway/policies")
    def list_gateway_policies() -> dict[str, list[GatewayPolicy]]:
        return {"items": gateway.list_policies()}

    @application.post(
        "/gateway/policies",
        response_model=GatewayPolicy,
        status_code=201,
    )
    def create_gateway_policy(policy: GatewayPolicyCreate) -> GatewayPolicy:
        try:
            return gateway.create_policy(policy)
        except PolicyNameConflict as error:
            raise HTTPException(
                status_code=409,
                detail=f"A policy named {str(error)!r} already exists.",
            ) from error

    @application.patch(
        "/gateway/policies/{policy_id}",
        response_model=GatewayPolicy,
    )
    def update_gateway_policy(
        policy_id: str, changes: GatewayPolicyUpdate
    ) -> GatewayPolicy:
        existing = gateway.get_policy(policy_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        values = existing.model_dump(exclude={"id", "created_at", "updated_at"})
        values.update(changes.model_dump(exclude_unset=True))
        try:
            updated = gateway.update_policy(
                policy_id, GatewayPolicyCreate.model_validate(values)
            )
        except PolicyNameConflict as error:
            raise HTTPException(
                status_code=409,
                detail=f"A policy named {str(error)!r} already exists.",
            ) from error
        if updated is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        return updated

    @application.delete(
        "/gateway/policies/{policy_id}",
        status_code=204,
        response_class=Response,
    )
    def delete_gateway_policy(policy_id: str) -> Response:
        if not gateway.delete_policy(policy_id):
            raise HTTPException(status_code=404, detail="Policy not found.")
        return Response(status_code=204)

    @application.post(
        "/gateway/inspect",
        response_model=GatewayInspectResponse,
    )
    def inspect_gateway_request(
        payload: GatewayInspectRequest, request: Request
    ) -> GatewayInspectResponse:
        client_ip = request.client.host if request.client is not None else "unknown"
        return gateway.inspect(payload, client_ip)

    @application.get(
        "/gateway/audit",
        response_model=GatewayAuditResponse,
    )
    def get_gateway_audit(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        severity: GatewaySeverity | None = None,
        action: GatewayAction | None = None,
        direction: GatewayDirection | None = None,
        start_date: date | None = None,
        end_date: date | None = None,
        search: str | None = Query(default=None, max_length=200),
    ) -> GatewayAuditResponse:
        if start_date is not None and end_date is not None and start_date > end_date:
            raise HTTPException(
                status_code=400,
                detail="start_date must be on or before end_date.",
            )
        return gateway.get_audit(
            limit=limit,
            offset=offset,
            severity=severity,
            action=action,
            direction=direction,
            start_date=start_date,
            end_date=end_date,
            search=search,
        )

    @application.get("/gateway/analytics")
    def get_gateway_analytics(
        start_date: date | None = None,
        end_date: date | None = None,
    ) -> dict[str, object]:
        try:
            return gateway.get_analytics(start_date, end_date)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

    static_dir = Path(__file__).resolve().parent / "static"

    @application.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(static_dir / "index.html")

    application.mount(
        "/static",
        StaticFiles(directory=static_dir),
        name="static",
    )

    return application


app = create_app()
