import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.database import get_db
from app.datashadow.service import DataShadowService
from app.models.resource import Resource
from app.schemas.resource import ResourceCreate, ResourceOut, ResourceUpdate
from app.security.admin_auth import is_admin_caller, require_admin_access

router = APIRouter(prefix="/resources", tags=["Protected Resources"])


def _to_out(r: Resource) -> ResourceOut:
    return ResourceOut(
        id=r.id,
        code=r.code,
        name=r.name,
        kind=r.kind,
        classification=r.classification,
        owner_team=r.owner_team,
        encryption=r.encryption,
        records_count=r.records_count,
        restrictions=r.restrictions,
        is_decoy=r.is_decoy,
        is_active=r.is_active,
        created_at=r.created_at,
        updated_at=r.updated_at,
    )


@router.get("", response_model=List[ResourceOut])
def list_resources(
    db: Session = Depends(get_db),
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> List[ResourceOut]:
    admin_principal = is_admin_caller(x_admin_key=x_admin_key, authorization=authorization)
    rows = DataShadowService.list_resources(db)
    if not admin_principal:
        rows = [r for r in rows if not r.is_decoy]
    return [_to_out(r) for r in rows]


@router.post("", response_model=ResourceOut, status_code=status.HTTP_201_CREATED)
def create_resource(
    payload: ResourceCreate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> ResourceOut:
    code_norm = payload.code.strip().upper()
    existing = db.query(Resource).filter(Resource.code == code_norm).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Resource '{code_norm}' already exists.",
        )
    res = Resource(
        id=f"res-{uuid.uuid4().hex[:8]}",
        code=code_norm,
        name=payload.name.strip(),
        kind=payload.kind,
        classification=payload.classification,
        owner_team=payload.owner_team,
        encryption=payload.encryption,
        records_count=payload.records_count,
        restrictions=payload.restrictions,
        is_decoy=payload.is_decoy,
        is_active=True,
    )
    db.add(res)
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Resource Registered",
        agent_id="ADMINISTRATOR",
        agent_name=admin,
        resource_name=res.code,
        decision="ALLOW",
        severity="INFO",
        policy_id="DATASHADOW-REG",
        summary=f"Created protected resource {res.code} ({res.classification}).",
        payload={"classification": res.classification},
    )
    db.commit()
    db.refresh(res)
    return _to_out(res)


@router.get("/{resource_id}", response_model=ResourceOut)
def get_resource(
    resource_id: str,
    db: Session = Depends(get_db),
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> ResourceOut:
    admin_principal = is_admin_caller(x_admin_key=x_admin_key, authorization=authorization)
    res = DataShadowService.get_resource_by_code_or_id(db, resource_id)
    if not res or (res.is_decoy and not admin_principal):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")
    return _to_out(res)


@router.patch("/{resource_id}", response_model=ResourceOut)
def update_resource(
    resource_id: str,
    payload: ResourceUpdate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> ResourceOut:
    res = DataShadowService.get_resource_by_code_or_id(db, resource_id)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")
    if payload.name is not None:
        res.name = payload.name
    if payload.classification is not None:
        res.classification = payload.classification
    if payload.owner_team is not None:
        res.owner_team = payload.owner_team
    if payload.restrictions is not None:
        res.restrictions = payload.restrictions
    if payload.is_active is not None:
        res.is_active = payload.is_active

    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Resource Classification Updated",
        agent_id="ADMINISTRATOR",
        agent_name=admin,
        resource_name=res.code,
        decision="ALLOW",
        severity="INFO",
        policy_id="DATASHADOW-CLASS",
        summary=f"Updated resource {res.code} classification={res.classification}.",
        payload={"classification": res.classification, "active": res.is_active},
    )
    db.commit()
    db.refresh(res)
    return _to_out(res)
