import json
import base64
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature


def create_crl():
    """Create an empty Certificate Revocation List."""
    return {
        "version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "revoked_vehicles": [],
        "signature": None,
    }


def revoke_vehicle(crl, vehicle_id):
    """Add a vehicle to the revocation list."""

    if not isinstance(vehicle_id, str) or not vehicle_id.strip():
        raise ValueError("Vehicle ID cannot be empty")

    if vehicle_id not in crl["revoked_vehicles"]:
        crl["revoked_vehicles"].append(vehicle_id)
        crl["revoked_vehicles"].sort()
        crl["version"] += 1
        crl["created_at"] = datetime.now(timezone.utc).isoformat()

    crl["signature"] = None
    return crl


def _crl_payload(crl):
    """Create deterministic CRL data for signing."""
    return {
        "version": crl["version"],
        "created_at": crl["created_at"],
        "revoked_vehicles": sorted(crl["revoked_vehicles"]),
    }


def sign_crl(crl, authority_private_key):
    """Sign the CRL using the Fleet Authority private key."""

    payload = json.dumps(
        _crl_payload(crl),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    signature = authority_private_key.sign(payload)
    crl["signature"] = base64.b64encode(signature).decode("ascii")

    return crl


def verify_crl(crl, authority_public_key):
    """Verify CRL authenticity and integrity."""

    try:
        if not isinstance(crl["version"], int) or crl["version"] < 1:
            return False

        if not isinstance(crl["revoked_vehicles"], list):
            return False

        if any(
            not isinstance(vehicle_id, str) or not vehicle_id.strip()
            for vehicle_id in crl["revoked_vehicles"]
        ):
            return False

        if len(set(crl["revoked_vehicles"])) != len(
            crl["revoked_vehicles"]
        ):
            return False

        signature = base64.b64decode(
            crl["signature"],
            validate=True,
        )

        payload = json.dumps(
            _crl_payload(crl),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        authority_public_key.verify(signature, payload)
        return True

    except (
        InvalidSignature,
        ValueError,
        KeyError,
        TypeError,
    ):
        return False


def is_vehicle_revoked(crl, vehicle_id, authority_public_key):
    """Check revocation only after verifying the CRL."""

    if not verify_crl(crl, authority_public_key):
        raise ValueError("Invalid CRL: verification failed")

    return vehicle_id in crl["revoked_vehicles"]
