import pytest

from engine.certificates import create_fleet_authority
from engine.revocation import (
    create_crl,
    revoke_vehicle,
    sign_crl,
    verify_crl,
    is_vehicle_revoked,
)


def test_empty_crl_is_valid_after_signing():
    private_key, public_key = create_fleet_authority()

    crl = create_crl()
    sign_crl(crl, private_key)

    assert verify_crl(crl, public_key)


def test_vehicle_revocation():
    private_key, public_key = create_fleet_authority()

    crl = create_crl()
    revoke_vehicle(crl, "VEHICLE-001")
    sign_crl(crl, private_key)

    assert is_vehicle_revoked(crl, "VEHICLE-001", public_key)
    assert not is_vehicle_revoked(crl, "VEHICLE-002", public_key)


def test_tampered_crl_rejected():
    private_key, public_key = create_fleet_authority()

    crl = create_crl()
    revoke_vehicle(crl, "VEHICLE-001")
    sign_crl(crl, private_key)

    crl["revoked_vehicles"].append("VEHICLE-999")

    assert not verify_crl(crl, public_key)


def test_wrong_authority_rejected():
    private_key, _ = create_fleet_authority()
    _, wrong_public_key = create_fleet_authority()

    crl = create_crl()
    sign_crl(crl, private_key)

    assert not verify_crl(crl, wrong_public_key)


def test_duplicate_revocation_does_not_duplicate_vehicle():
    private_key, public_key = create_fleet_authority()

    crl = create_crl()
    revoke_vehicle(crl, "VEHICLE-001")
    revoke_vehicle(crl, "VEHICLE-001")
    sign_crl(crl, private_key)

    assert crl["revoked_vehicles"].count("VEHICLE-001") == 1
    assert verify_crl(crl, public_key)


def test_unsigned_crl_rejected():
    _, public_key = create_fleet_authority()

    crl = create_crl()

    assert not verify_crl(crl, public_key)


def test_invalid_crl_cannot_be_used_for_revocation_check():
    _, public_key = create_fleet_authority()

    crl = create_crl()

    with pytest.raises(ValueError):
        is_vehicle_revoked(crl, "VEHICLE-001", public_key)
