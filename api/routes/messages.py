from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import MessageRecord, EventRecord
from api.schemas import MessageCreate, MessageResponse
from engine.message_security import MessageGuard

router = APIRouter(prefix="/messages", tags=["Messages"])

message_guard = MessageGuard()


@router.post("/", response_model=MessageResponse, status_code=201)
def send_message(
    message_data: MessageCreate,
    db: Session = Depends(get_db),
):
    existing = db.query(MessageRecord).filter(
        MessageRecord.message_id == message_data.message_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Duplicate message ID",
        )

    message = message_data.model_dump()

    accepted = message_guard.validate_message(
        message,
        receiver_id=message_data.receiver_id,
        current_time=message_data.created_at,
    )

    if not accepted:
        raise HTTPException(
            status_code=400,
            detail="Message rejected by replay or TTL protection",
        )

    record = MessageRecord(
        **message,
        status="accepted",
    )

    db.add(record)
    db.add(
        EventRecord(
            event_type="MESSAGE_ACCEPTED",
            entity_id=message_data.message_id,
            details="{}",
        )
    )

    db.commit()
    db.refresh(record)

    return record


@router.get("/", response_model=list[MessageResponse])
def list_messages(db: Session = Depends(get_db)):
    return db.query(MessageRecord).order_by(
        MessageRecord.id
    ).all()


@router.get("/{message_id}", response_model=MessageResponse)
def get_message(message_id: str, db: Session = Depends(get_db)):
    message = db.query(MessageRecord).filter(
        MessageRecord.message_id == message_id
    ).first()

    if not message:
        raise HTTPException(
            status_code=404,
            detail="Message not found",
        )

    return message
