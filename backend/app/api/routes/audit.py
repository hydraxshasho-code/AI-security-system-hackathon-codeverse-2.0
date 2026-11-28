import json
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.database import get_db
from app.security.admin_auth import require_admin_access

router = APIRouter(prefix="/audit", tags=["Audit & Evidence"])


@router.get("/records")
def list_audit_records(
    limit: int = Query(default=50, ge=1, le=200),
    agent_id: Optional[str] = Query(default=None, min_length=2, max_length=64),
    db: Session = Depends(get_db),
    _admin: str = Depends(require_admin_access),
):
    rows = AuditService.list_audit_records(db, limit=limit, agent_id=agent_id)
    return [
        {
            "id": r.id,
            "request_id": r.request_id,
            "event_type": r.event_type,
            "agent_id": r.agent_id,
            "agent_name": r.agent_name,
            "resource_name": r.resource_name,
            "decision": r.decision,
            "severity": r.severity,
            "policy_id": r.policy_id,
            "summary": r.summary,
            "payload": json.loads(r.payload_json or "{}"),
            "sha256_hash": r.sha256_hash,
            "prev_hash": r.prev_hash,
            "created_at": r.created_at,
        }
        for r in rows
    ]
