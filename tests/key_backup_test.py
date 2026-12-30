import json
import re
from base64 import b64encode
from pathlib import Path

import pytest
import vodozemac
from unpaddedbase64 import encode_base64

from nio.crypto import BackupDecryptionKey, InboundGroupSession, OutboundGroupSession

VECTOR = json.loads(Path("tests/data/key_backup/js_sdk_vector.json").read_text())
ROOM_ID = "!test:example.org"


def encrypt(key, plaintext):
    """Create a KeyBackupData object that is encrypted for the given key."""
    message = vodozemac.PkEncryption.from_key(
        vodozemac.Curve25519PublicKey.from_base64(key.public_key)
    ).encrypt(plaintext)

    return {
        "first_message_index": 0,
        "forwarded_count": 0,
        "is_verified": True,
        "session_data": {
            "ephemeral": encode_base64(message.ephemeral_key),
            "ciphertext": encode_base64(message.ciphertext),
            "mac": encode_base64(message.mac),
        },
    }


@pytest.fixture
def key():
    return BackupDecryptionKey(b"k" * 32)


@pytest.fixture
def session():
    return InboundGroupSession(
        OutboundGroupSession().session_key, "ed25519_key", "curve25519_key", ROOM_ID
    )


@pytest.fixture
def session_data(session):
    return {
        "algorithm": "m.megolm.v1.aes-sha2",
        "forwarding_curve25519_key_chain": ["forwarder"],
        "sender_claimed_keys": {"ed25519": session.ed25519},
        "sender_key": session.sender_key,
        "session_key": session.export_session(0),
    }


class TestClass:
    def test_published_vector(self):
        key = BackupDecryptionKey.from_base64(VECTOR["decryption_key"])
        assert key.public_key == VECTOR["backup_info"]["auth_data"]["public_key"]

        expected = VECTOR["session"]
        session = key.decrypt_session(
            VECTOR["room_id"], expected["session_id"], VECTOR["key_backup_data"]
        )
        assert session.id == expected["session_id"]
        assert session.room_id == VECTOR["room_id"]
        assert session.sender_key == expected["sender_key"]
        assert session.ed25519 == expected["sender_claimed_keys"]["ed25519"]
        assert session.imported

        plaintext, _ = session.decrypt(
            VECTOR["encrypted_event"]["content"]["ciphertext"]
        )
        assert json.loads(plaintext)["content"] == VECTOR["clear_event"]["content"]

    def test_wrong_key(self):
        key = BackupDecryptionKey.from_base64(VECTOR["wrong_decryption_key"])

        with pytest.raises(ValueError, match="Can't restore session"):
            key.decrypt_session(
                VECTOR["room_id"],
                VECTOR["session"]["session_id"],
                VECTOR["key_backup_data"],
            )

    def test_key_encoding(self, key):
        padded = b64encode(b"k" * 32).decode()
        assert padded.endswith("=")
        assert BackupDecryptionKey.from_base64(padded).public_key == key.public_key
        assert (
            BackupDecryptionKey.from_base64(padded.rstrip("=")).public_key
            == key.public_key
        )

        with pytest.raises(ValueError, match="got 31 bytes"):
            BackupDecryptionKey(b"k" * 31)

    def test_decrypt_session(self, key, session, session_data):
        key_data = encrypt(key, json.dumps(session_data).encode())
        restored = key.decrypt_session(ROOM_ID, session.id, key_data)

        assert restored.id == session.id
        assert restored.first_known_index == 0
        assert restored.forwarding_chain == ["forwarder"]
        assert restored.imported

    @pytest.mark.parametrize(
        "field, value",
        [
            ("mac", encode_base64(b"\0" * 8)),
            ("mac", ""),
            ("mac", 1),
            ("ciphertext", encode_base64(b"short")),
            ("ciphertext", ""),
            ("ciphertext", "not base64!"),
            ("ephemeral", encode_base64(b"short")),
            ("ephemeral", None),
        ],
    )
    def test_malformed_encryption(self, key, session, session_data, field, value):
        key_data = encrypt(key, json.dumps(session_data).encode())
        key_data["session_data"][field] = value

        with pytest.raises(ValueError, match=re.escape(session.id)):
            key.decrypt_session(ROOM_ID, session.id, key_data)

    @pytest.mark.parametrize("key_data", [None, [], "data", {}, {"session_data": 1}])
    def test_malformed_key_data(self, key, key_data):
        with pytest.raises(ValueError, match="Malformed session"):
            key.decrypt_session(ROOM_ID, "session", key_data)

    @pytest.mark.parametrize(
        "plaintext", [b"", b"no json", b"\xff\xfe", b"[]", b"1", b"[" * 200000]
    )
    def test_malformed_plaintext(self, key, plaintext):
        with pytest.raises(ValueError):
            key.decrypt_session(ROOM_ID, "session", encrypt(key, plaintext))

    @pytest.mark.parametrize(
        "field, value",
        [
            ("algorithm", "m.megolm.v2"),
            ("algorithm", None),
            ("forwarding_curve25519_key_chain", [1]),
            ("sender_claimed_keys", None),
            ("sender_claimed_keys", {"ed25519": 1}),
            ("sender_key", None),
            ("session_key", "AAAA"),
            ("session_key", ""),
        ],
    )
    def test_malformed_session_data(self, key, session, session_data, field, value):
        session_data[field] = value
        key_data = encrypt(key, json.dumps(session_data).encode())

        with pytest.raises(ValueError, match=re.escape(session.id)) as e:
            key.decrypt_session(ROOM_ID, session.id, key_data)

        assert session.export_session(0) not in str(e.value)

    def test_optional_session_data(self, key, session, session_data):
        """matrix-rust-sdk accepts sessions without this information."""
        session_data["sender_claimed_keys"] = {}
        del session_data["forwarding_curve25519_key_chain"]
        key_data = encrypt(key, json.dumps(session_data).encode())

        restored = key.decrypt_session(ROOM_ID, session.id, key_data)
        assert restored.id == session.id
        assert restored.ed25519 == ""
        assert restored.forwarding_chain == []

    def test_errors_do_not_leak_keys(self, key, session, session_data):
        del session_data["sender_key"]
        key_data = encrypt(key, json.dumps(session_data).encode())

        with pytest.raises(ValueError) as e:
            key.decrypt_session(ROOM_ID, session.id, key_data)

        assert session_data["session_key"] not in str(e.value)

    def test_session_id_mismatch(self, key, session, session_data):
        key_data = encrypt(key, json.dumps(session_data).encode())

        with pytest.raises(
            ValueError, match=f"contains session {re.escape(session.id)}"
        ):
            key.decrypt_session(ROOM_ID, encode_base64(b"\0" * 32), key_data)
