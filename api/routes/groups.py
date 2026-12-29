from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import FleetGroup, EventRecord
from api.schemas import GroupCreate, GroupResponse

router = APIRouter(prefix="/groups", tags=["Groups"])


@router.post("/", response_model=GroupResponse, status_code=201)
def create_group(
    group_data: GroupCreate,
    db: Session = Depends(get_db),
):
    existing = db.query(FleetGroup).filter(
        FleetGroup.group_id == group_data.group_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Group already exists",
        )

    group = FleetGroup(
        group_id=group_data.group_id,
        name=group_data.name,
    )

    db.add(group)
    db.add(
        EventRecord(
            event_type="GROUP_CREATED",
            entity_id=group_data.group_id,
            details="{}",
        )
    )

    db.commit()
    db.refresh(group)

    return group


@router.get("/", response_model=list[GroupResponse])
def list_groups(db: Session = Depends(get_db)):
    return db.query(FleetGroup).order_by(FleetGroup.id).all()


@router.get("/{group_id}", response_model=GroupResponse)
def get_group(group_id: str, db: Session = Depends(get_db)):
    group = db.query(FleetGroup).filter(
        FleetGroup.group_id == group_id
    ).first()

    if not group:
        raise HTTPException(
            status_code=404,
            detail="Group not found",
        )

    return group
