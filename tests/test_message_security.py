
import pytest

from engine.message_security import MessageGuard


def create_message(message_id, created_at=10, ttl=30):
    return {
        "message_id": message_id,
        "sender_id": "VEHICLE-001",
        "receiver_id": "VEHICLE-002",
        "payload": "Road obstruction alert",
        "created_at": created_at,
        "ttl": ttl,
    }


def test_valid_message_accepted():
    guard = MessageGuard()

    result = guard.validate_message(
        create_message("MSG-001"),
        "VEHICLE-002",
        15,
    )

    assert result == "accepted"


def test_duplicate_message_rejected():
    guard = MessageGuard()
    message = create_message("MSG-002")

    assert guard.validate_message(
        message, "VEHICLE-002", 15
    ) == "accepted"

    assert guard.validate_message(
        message, "VEHICLE-002", 16
    ) == "duplicate"


def test_expired_message_rejected():
    guard = MessageGuard()

    result = guard.validate_message(
        create_message("MSG-003", created_at=10, ttl=5),
        "VEHICLE-002",
        16,
    )

    assert result == "expired"


def test_message_at_ttl_boundary_accepted():
    guard = MessageGuard()

    result = guard.validate_message(
        create_message("MSG-004", created_at=10, ttl=5),
        "VEHICLE-002",
        15,
    )

    assert result == "accepted"


def test_valid_out_of_order_message_accepted():
    guard = MessageGuard()

    newer = create_message("MSG-005", created_at=12)
    older = create_message("MSG-006", created_at=10)

    assert guard.validate_message(
        newer, "VEHICLE-002", 16
    ) == "accepted"

    assert guard.validate_message(
        older, "VEHICLE-002", 17
    ) == "accepted"


def test_future_message_rejected():
    guard = MessageGuard()

    result = guard.validate_message(
        create_message("MSG-007", created_at=20),
        "VEHICLE-002",
        15,
    )

    assert result == "future_message"


def test_wrong_receiver_rejected():
    guard = MessageGuard()

    result = guard.validate_message(
        create_message("MSG-008"),
        "VEHICLE-003",
        15,
    )

    assert result == "not_for_receiver"


def test_invalid_ttl_rejected():
    guard = MessageGuard()

    result = guard.validate_message(
        create_message("MSG-009", ttl=0),
        "VEHICLE-002",
        15,
    )

    assert result == "invalid"


def test_missing_message_field_rejected():
    guard = MessageGuard()
    message = create_message("MSG-010")
    del message["message_id"]

    assert guard.validate_message(
        message, "VEHICLE-002", 15
    ) == "invalid"


def test_message_history_is_receiver_specific():
    guard = MessageGuard()
    message = create_message("MSG-011")

    assert guard.validate_message(
        message, "VEHICLE-002", 15
    ) == "accepted"

    # A separate receiver has a separate replay history.
    message_for_other_receiver = {
        **message,
        "receiver_id": "VEHICLE-003",
    }

    assert guard.validate_message(
        message_for_other_receiver,
        "VEHICLE-003",
        15,
    ) == "accepted"


def test_processed_message_count():
    guard = MessageGuard()

    guard.validate_message(
        create_message("MSG-012"),
        "VEHICLE-002",
        15,
    )

    guard.validate_message(
        create_message("MSG-013"),
        "VEHICLE-002",
        15,
    )

    assert guard.get_processed_count("VEHICLE-002") == 2
