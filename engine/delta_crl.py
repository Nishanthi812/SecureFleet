import json
import base64
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature


def create_delta_crl(previous_version, new_version, revoked_vehicles):
    """Create an incremental revocation update."""

    if previous_version < 1:
        raise ValueError("Previous version must be at least 1")

    if new_version != previous_version + 1:
        raise ValueError("New version must be exactly one higher")

    if not isinstance(revoked_vehicles, list):
        raise ValueError("Revoked vehicles must be a list")

    if any(
        not isinstance(vehicle_id, str) or not vehicle_id.strip()
        for vehicle_id in revoked_vehicles
    ):
        raise ValueError("Invalid vehicle ID")

    if len(set(revoked_vehicles)) != len(revoked_vehicles):
        raise ValueError("Duplicate vehicle IDs are not allowed")

    return {
        "base_version": previous_version,
        "version": new_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "revoked_vehicles": sorted(revoked_vehicles),
        "signature": None,
    }


def _delta_payload(delta):
    return {
        "base_version": delta["base_version"],
        "version": delta["version"],
        "created_at": delta["created_at"],
        "revoked_vehicles": delta["revoked_vehicles"],
    }


def sign_delta_crl(delta, authority_private_key):
    """Sign the delta CRL using the Fleet Authority."""

    payload = json.dumps(
        _delta_payload(delta),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    signature = authority_private_key.sign(payload)

    delta["signature"] = base64.b64encode(
        signature
    ).decode("ascii")

    return delta


def verify_delta_crl(delta, authority_public_key):
    """Verify delta CRL authenticity and integrity."""

    try:
        base_version = delta["base_version"]
        version = delta["version"]
        vehicles = delta["revoked_vehicles"]

        if (
            not isinstance(base_version, int)
            or isinstance(base_version, bool)
            or base_version < 1
        ):
            return False

        if (
            not isinstance(version, int)
            or isinstance(version, bool)
            or version != base_version + 1
        ):
            return False

        if not isinstance(vehicles, list):
            return False

        if any(
            not isinstance(vehicle_id, str) or not vehicle_id.strip()
            for vehicle_id in vehicles
        ):
            return False

        if len(set(vehicles)) != len(vehicles):
            return False

        if vehicles != sorted(vehicles):
            return False

        signature = base64.b64decode(
            delta["signature"],
            validate=True,
        )

        payload = json.dumps(
            _delta_payload(delta),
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


def apply_delta_crl(current_crl, delta, authority_public_key):
    """Apply a verified delta only to its matching base version."""

    if not verify_delta_crl(delta, authority_public_key):
        raise ValueError("Invalid delta CRL signature or contents")

    if current_crl["version"] != delta["base_version"]:
        raise ValueError("Delta CRL base version mismatch")

    existing = set(current_crl["revoked_vehicles"])
    incoming = set(delta["revoked_vehicles"])

    if existing.intersection(incoming):
        raise ValueError("Delta contains an already revoked vehicle")

    updated_crl = {
        "version": delta["version"],
        "created_at": delta["created_at"],
        "revoked_vehicles": sorted(existing.union(incoming)),
        "signature": None,
    }

    return updated_crl
