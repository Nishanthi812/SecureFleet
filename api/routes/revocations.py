
import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import RevocationState, RevocationDelta

from api.security_state import (
    authority_private_key,
    authority_public_key,
)

from engine.revocation import (
    create_crl,
    sign_crl,
    verify_crl,
    is_vehicle_revoked,
)

from engine.delta_crl import (
    create_delta_crl,
    sign_delta_crl,
    verify_delta_crl,
    apply_delta_crl,
)


router = APIRouter(
    prefix="/revocations",
    tags=["Revocations"],
)


class RevokeRequest(BaseModel):
    vehicle_id: str = Field(min_length=1, max_length=100)


def get_or_create_crl(db: Session):
    """Load the current CRL or initialise the first signed CRL."""

    state = db.query(RevocationState).filter(
        RevocationState.id == 1
    ).first()

    if state is None:
        crl = sign_crl(
            create_crl(),
            authority_private_key,
        )

        state = RevocationState(
            id=1,
            crl_json=json.dumps(crl),
        )

        db.add(state)
        db.commit()
        db.refresh(state)

    crl = json.loads(state.crl_json)

    if not verify_crl(crl, authority_public_key):
        raise HTTPException(
            status_code=500,
            detail="Stored CRL signature verification failed",
        )

    return state, crl


@router.post("/")
def revoke_vehicle(
    request: RevokeRequest,
    db: Session = Depends(get_db),
):
    """Revoke a vehicle using a signed delta CRL."""

    vehicle_id = request.vehicle_id.strip()

    if not vehicle_id:
        raise HTTPException(
            status_code=422,
            detail="Vehicle ID cannot be empty",
        )

    state, current_crl = get_or_create_crl(db)

    if is_vehicle_revoked(
        current_crl,
        vehicle_id,
        authority_public_key,
    ):
        raise HTTPException(
            status_code=409,
            detail="Vehicle is already revoked",
        )

    try:
        # Create and sign the incremental revocation update.
        delta = create_delta_crl(
            previous_version=current_crl["version"],
            new_version=current_crl["version"] + 1,
            revoked_vehicles=[vehicle_id],
        )

        delta = sign_delta_crl(
            delta,
            authority_private_key,
        )

        # Verify the delta before applying it.
        if not verify_delta_crl(delta, authority_public_key):
            raise ValueError("Delta CRL signature verification failed")

        # Apply the delta to the existing full CRL.
        updated_crl = apply_delta_crl(
            current_crl,
            delta,
            authority_public_key,
        )

        # Sign the updated full CRL.
        updated_crl = sign_crl(
            updated_crl,
            authority_private_key,
        )

        if not verify_crl(updated_crl, authority_public_key):
            raise ValueError("Updated CRL verification failed")

        # Persist the full CRL.
        state.crl_json = json.dumps(updated_crl)

        # Persist the signed delta history.
        delta_record = RevocationDelta(
            base_version=delta["base_version"],
            version=delta["version"],
            delta_json=json.dumps(delta),
        )

        db.add(delta_record)
        db.commit()

        return {
            "vehicle_id": vehicle_id,
            "status": "revoked",
            "crl_version": updated_crl["version"],
            "delta_crl": delta,
            "full_crl_verified": True,
        }

    except Exception as exc:
        db.rollback()

        if isinstance(exc, HTTPException):
            raise

        raise HTTPException(
            status_code=500,
            detail=f"Revocation processing failed: {str(exc)}",
        ) from exc


@router.get("/crl")
def get_current_crl(
    db: Session = Depends(get_db),
):
    """Retrieve the latest signed full CRL."""

    _, crl = get_or_create_crl(db)

    return {
        "crl": crl,
        "signature_verified": True,
    }


@router.get("/deltas")
def get_delta_history(
    db: Session = Depends(get_db),
):
    """Retrieve stored signed delta CRL updates."""

    records = (
        db.query(RevocationDelta)
        .order_by(RevocationDelta.version.asc())
        .all()
    )

    return {
        "total_deltas": len(records),
        "deltas": [
            json.loads(record.delta_json)
            for record in records
        ],
    }


@router.get("/{vehicle_id}")
def get_revocation_status(
    vehicle_id: str,
    db: Session = Depends(get_db),
):
    """Check vehicle status against the verified full CRL."""

    _, crl = get_or_create_crl(db)

    revoked = is_vehicle_revoked(
        crl,
        vehicle_id,
        authority_public_key,
    )

    return {
        "vehicle_id": vehicle_id,
        "revoked": revoked,
        "status": "revoked" if revoked else "active",
        "crl_version": crl["version"],
        "signature_verified": True,
    }
