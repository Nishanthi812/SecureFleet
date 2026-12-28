import pytest

from engine.certificates import create_fleet_authority
from engine.revocation import create_crl, sign_crl
from engine.delta_crl import (
    create_delta_crl,
    sign_delta_crl,
    verify_delta_crl,
    apply_delta_crl,
)


def test_create_and_verify_delta():
    private_key, public_key = create_fleet_authority()

    delta = create_delta_crl(1, 2, ["VEHICLE-002"])
    sign_delta_crl(delta, private_key)

    assert verify_delta_crl(delta, public_key)


def test_apply_valid_delta():
    private_key, public_key = create_fleet_authority()

    current = create_crl()
    current["revoked_vehicles"] = ["VEHICLE-001"]
    sign_crl(current, private_key)

    delta = create_delta_crl(1, 2, ["VEHICLE-002"])
    sign_delta_crl(delta, private_key)

    updated = apply_delta_crl(current, delta, public_key)

    assert updated["version"] == 2
    assert updated["revoked_vehicles"] == [
        "VEHICLE-001",
        "VEHICLE-002",
    ]


def test_wrong_base_version_rejected():
    private_key, public_key = create_fleet_authority()

    current = create_crl()
    sign_crl(current, private_key)

    delta = create_delta_crl(2, 3, ["VEHICLE-002"])
    sign_delta_crl(delta, private_key)

    with pytest.raises(ValueError, match="base version mismatch"):
        apply_delta_crl(current, delta, public_key)


def test_tampered_delta_rejected():
    private_key, public_key = create_fleet_authority()

    delta = create_delta_crl(1, 2, ["VEHICLE-002"])
    sign_delta_crl(delta, private_key)

    delta["revoked_vehicles"].append("VEHICLE-999")

    assert not verify_delta_crl(delta, public_key)


def test_wrong_authority_rejected():
    private_key, _ = create_fleet_authority()
    _, wrong_public_key = create_fleet_authority()

    delta = create_delta_crl(1, 2, ["VEHICLE-002"])
    sign_delta_crl(delta, private_key)

    assert not verify_delta_crl(delta, wrong_public_key)


def test_invalid_version_sequence_rejected():
    with pytest.raises(ValueError):
        create_delta_crl(1, 3, ["VEHICLE-002"])


def test_duplicate_vehicle_rejected():
    with pytest.raises(ValueError):
        create_delta_crl(
            1,
            2,
            ["VEHICLE-002", "VEHICLE-002"],
        )


def test_already_revoked_vehicle_rejected():
    private_key, public_key = create_fleet_authority()

    current = create_crl()
    current["revoked_vehicles"] = ["VEHICLE-001"]
    sign_crl(current, private_key)

    delta = create_delta_crl(1, 2, ["VEHICLE-001"])
    sign_delta_crl(delta, private_key)

    with pytest.raises(ValueError, match="already revoked"):
        apply_delta_crl(current, delta, public_key)
