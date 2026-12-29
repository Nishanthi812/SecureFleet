
class MessageGuard:
    """
    Validate incoming messages against replay and TTL rules.

    Each receiver maintains its own processed-message history.
    """

    def __init__(self):
        self.processed_messages = {}

    def validate_message(self, message, receiver_id, current_time):
        """
        Return the validation status of an incoming message.

        A valid delayed message is accepted even if its timestamp
        is older than a previously accepted message.
        """

        required_fields = {
            "message_id",
            "sender_id",
            "receiver_id",
            "payload",
            "created_at",
            "ttl",
        }

        if not isinstance(message, dict):
            return "invalid"

        if not required_fields.issubset(message):
            return "invalid"

        message_id = message["message_id"]
        sender_id = message["sender_id"]
        target_id = message["receiver_id"]
        created_at = message["created_at"]
        ttl = message["ttl"]

        if not isinstance(message_id, str) or not message_id.strip():
            return "invalid"

        if not isinstance(sender_id, str) or not sender_id.strip():
            return "invalid"

        if not isinstance(target_id, str) or not target_id.strip():
            return "invalid"

        if target_id != receiver_id:
            return "not_for_receiver"

        if (
            isinstance(created_at, bool)
            or not isinstance(created_at, (int, float))
        ):
            return "invalid"

        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, (int, float))
            or ttl <= 0
        ):
            return "invalid"

        if (
            isinstance(current_time, bool)
            or not isinstance(current_time, (int, float))
        ):
            return "invalid"

        if created_at < 0 or current_time < 0:
            return "invalid"

        if created_at > current_time:
            return "future_message"

        if current_time > created_at + ttl:
            return "expired"

        receiver_history = self.processed_messages.setdefault(
            receiver_id, set()
        )

        if message_id in receiver_history:
            return "duplicate"

        receiver_history.add(message_id)

        return "accepted"

    def get_processed_count(self, receiver_id):
        """Return the number of unique accepted messages."""
        return len(self.processed_messages.get(receiver_id, set()))
