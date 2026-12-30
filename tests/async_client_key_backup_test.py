import json
import threading
import time
from pathlib import Path

import pytest
import pytest_asyncio
import vodozemac
from unpaddedbase64 import encode_base64

from nio import (
    AsyncClient,
    AsyncClientConfig,
    EncryptionError,
    ErrorResponse,
    GetAccountDataError,
    LocalProtocolError,
    LoginResponse,
    MegolmEvent,
    RoomKeysError,
    RoomKeysResponse,
    RoomKeysVersionError,
    RoomKeysVersionResponse,
    RoomMessageText,
)
from nio.api import MATRIX_API_PATH_V3
from nio.crypto import (
    BackupDecryptionKey,
    InboundGroupSession,
    KeyBackupRestoreResult,
    OutboundGroupSession,
)
from nio.crypto.ssss import SecretStorageKeyInfo, decode_recovery_key, encrypt_secret

BASE_URL_V3 = f"https://example.org{MATRIX_API_PATH_V3}"

ALICE_ID = "@alice:example.org"
ALICE_DEVICE_ID = "JLAFKJWSCS"
BOB_ID = "@bob:example.org"
ROOM_ID = "!test:example.org"

RECOVERY_KEY = "EsSz ykH7 LCZx 7Cae cmKD wcmY JRXi Ybtu 8iQ3 t8Ez nRwK pUY1"
WRONG_RECOVERY_KEY = "EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd"
PASSPHRASE = "nio-test-passphrase"
KEY_ID = "nio_test_key"
BACKUP_KEY = b"nio-test-key-backup-private-key!"

FIXTURES = Path("tests/data/cross_signing")
NOT_FOUND = {"errcode": "M_NOT_FOUND", "error": "Not found"}


def load_fixture(name):
    return json.loads((FIXTURES / name).read_text())


def account_data_url(event_type):
    return f"{BASE_URL_V3}/user/{ALICE_ID}/account_data/{event_type}"


def backup_entry(session):
    """Encrypt a session like another client of the user would do."""
    data = {
        "algorithm": "m.megolm.v1.aes-sha2",
        "forwarding_curve25519_key_chain": [],
        "sender_claimed_keys": {"ed25519": session.ed25519},
        "sender_key": session.sender_key,
        "session_key": session.export_session(session.first_known_index),
    }
    public_key = BackupDecryptionKey(BACKUP_KEY).public_key
    message = vodozemac.PkEncryption.from_key(
        vodozemac.Curve25519PublicKey.from_base64(public_key)
    ).encrypt(json.dumps(data).encode())

    return {
        "first_message_index": session.first_known_index,
        "forwarded_count": 0,
        "is_verified": True,
        "session_data": {
            "ephemeral": encode_base64(message.ephemeral_key),
            "ciphertext": encode_base64(message.ciphertext),
            "mac": encode_base64(message.mac),
        },
    }


class BobsSession:
    """A group session of Bob with one message, which Alice can't decrypt."""

    def __init__(self):
        outbound_session = OutboundGroupSession()
        outbound_session.mark_as_shared()
        self.session = InboundGroupSession(
            outbound_session.session_key, "bob_ed25519", "bob_curve25519", ROOM_ID
        )
        plaintext = {
            "type": "m.room.message",
            "content": {"msgtype": "m.text", "body": "an old message"},
            "room_id": ROOM_ID,
        }
        self.event = {
            "event_id": "$event",
            "type": "m.room.encrypted",
            "sender": BOB_ID,
            "origin_server_ts": int(time.time()),
            "room_id": ROOM_ID,
            "content": {
                "algorithm": "m.megolm.v1.aes-sha2",
                "ciphertext": outbound_session.encrypt(json.dumps(plaintext)),
                "device_id": "BOBDEVICE",
                "sender_key": "bob_curve25519",
                "session_id": self.session.id,
            },
        }


@pytest.fixture
def bobs_session():
    return BobsSession()


@pytest_asyncio.fixture
async def alice(tempdir):
    client = AsyncClient(
        "https://example.org",
        ALICE_ID,
        ALICE_DEVICE_ID,
        tempdir,
        config=AsyncClientConfig(max_timeouts=3),
    )
    await client.receive_response(LoginResponse(ALICE_ID, ALICE_DEVICE_ID, "abc123"))
    yield client
    await client.close()


@pytest.mark.asyncio
class TestClass:
    def mock_secret_storage(self, aioresponse, key_info="secret_storage_key.json"):
        aioresponse.get(
            account_data_url("m.secret_storage.default_key"),
            payload=load_fixture("default_key.json"),
        )
        aioresponse.get(
            account_data_url(f"m.secret_storage.key.{KEY_ID}"),
            payload=load_fixture(key_info),
        )

    def mock_secret(self, aioresponse, storage_key):
        encrypted = encrypt_secret(
            storage_key, "m.megolm_backup.v1", encode_base64(BACKUP_KEY).encode()
        )
        aioresponse.get(
            account_data_url("m.megolm_backup.v1"),
            payload={"encrypted": {KEY_ID: encrypted}},
        )

    def mock_version(self, aioresponse, status=200, payload=None, **changes):
        backup = {
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": {"public_key": BackupDecryptionKey(BACKUP_KEY).public_key},
            "count": 1,
            "etag": "1",
            "version": "7",
        }
        aioresponse.get(
            f"{BASE_URL_V3}/room_keys/version",
            status=status,
            payload=payload or {**backup, **changes},
        )

    def mock_keys(self, aioresponse, sessions=None, status=200, payload=None):
        aioresponse.get(
            f"{BASE_URL_V3}/room_keys/keys?version=7",
            status=status,
            payload=payload or {"rooms": {ROOM_ID: {"sessions": sessions}}},
        )

    async def test_requests(self, alice, aioresponse):
        self.mock_version(aioresponse)
        response = await alice.room_keys_version()
        assert isinstance(response, RoomKeysVersionResponse)
        assert response.version == "7"

        self.mock_keys(aioresponse, {"session": {}})
        response = await alice.room_keys("7")
        assert isinstance(response, RoomKeysResponse)
        assert response.rooms == {ROOM_ID: {"session": {}}}

    async def test_restore_from_recovery_key(self, alice, aioresponse, bobs_session):
        event = MegolmEvent.from_dict(bobs_session.event)
        with pytest.raises(EncryptionError):
            alice.decrypt_event(event)

        self.mock_secret_storage(aioresponse)
        self.mock_secret(aioresponse, decode_recovery_key(RECOVERY_KEY))
        self.mock_version(aioresponse)
        session = bobs_session.session
        self.mock_keys(aioresponse, {session.id: backup_entry(session)})

        result = await alice.restore_key_backup_from_recovery_key(RECOVERY_KEY)
        assert result == KeyBackupRestoreResult("7", total=1, imported=1, failed=0)

        decrypted_event = alice.decrypt_event(event)
        assert isinstance(decrypted_event, RoomMessageText)
        assert decrypted_event.body == "an old message"
        assert decrypted_event.decrypted
        assert not decrypted_event.verified

        stored_session = alice.store.load_inbound_group_sessions().get(
            ROOM_ID, session.sender_key, session.id
        )
        assert stored_session.imported

        aioresponse.get(
            f"{BASE_URL_V3}/rooms/{ROOM_ID}/messages?dir=b&limit=10",
            payload={"chunk": [bobs_session.event], "start": "a", "end": "b"},
        )
        messages = await alice.room_messages(ROOM_ID)
        assert [e.body for e in messages.chunk] == ["an old message"]

    async def test_restore_from_passphrase(self, alice, aioresponse, bobs_session):
        self.mock_secret_storage(aioresponse, "secret_storage_key_passphrase.json")
        key_info = await alice.get_secret_storage_default_key()

        self.mock_secret_storage(aioresponse, "secret_storage_key_passphrase.json")
        self.mock_secret(aioresponse, key_info.key_from_passphrase(PASSPHRASE))
        self.mock_version(aioresponse)
        session = bobs_session.session
        self.mock_keys(aioresponse, {session.id: backup_entry(session)})

        result = await alice.restore_key_backup_from_passphrase(PASSPHRASE)
        assert result == KeyBackupRestoreResult("7", total=1, imported=1, failed=0)

    async def test_restore_from_passphrase_off_the_event_loop(
        self, alice, aioresponse, bobs_session, monkeypatch
    ):
        self.mock_secret_storage(aioresponse, "secret_storage_key_passphrase.json")
        key_info = await alice.get_secret_storage_default_key()
        storage_key = key_info.key_from_passphrase(PASSPHRASE)

        threads = []
        key_from_passphrase = SecretStorageKeyInfo.key_from_passphrase

        def record_thread(self, passphrase):
            threads.append(threading.current_thread())
            return key_from_passphrase(self, passphrase)

        monkeypatch.setattr(SecretStorageKeyInfo, "key_from_passphrase", record_thread)
        self.mock_secret_storage(aioresponse, "secret_storage_key_passphrase.json")
        self.mock_secret(aioresponse, storage_key)
        self.mock_version(aioresponse)
        session = bobs_session.session
        self.mock_keys(aioresponse, {session.id: backup_entry(session)})

        result = await alice.restore_key_backup_from_passphrase(PASSPHRASE)
        assert result == KeyBackupRestoreResult("7", total=1, imported=1, failed=0)
        assert len(threads) == 1
        assert threads[0] is not threading.current_thread()

    async def test_restore_twice(self, alice, aioresponse, bobs_session):
        session = bobs_session.session

        for imported in (1, 0):
            self.mock_version(aioresponse)
            self.mock_keys(aioresponse, {session.id: backup_entry(session)})
            result = await alice.restore_key_backup(BACKUP_KEY)
            assert result == KeyBackupRestoreResult("7", 1, imported, failed=0)

    async def test_restore_skips_bad_sessions(self, alice, aioresponse):
        good, conflicting, bad = (BobsSession().session for _ in range(3))
        bad_entry = backup_entry(bad)
        bad_entry["session_data"]["mac"] = encode_base64(b"\0" * 8)
        sessions = {
            "malformed": None,
            bad.id: bad_entry,
            good.id: backup_entry(good),
            conflicting.id: backup_entry(conflicting),
        }
        conflicting.room_id = "!other:example.org"
        alice.olm.inbound_group_store.add(conflicting)

        self.mock_version(aioresponse)
        self.mock_keys(aioresponse, sessions)
        result = await alice.restore_key_backup(BACKUP_KEY)
        assert result == KeyBackupRestoreResult("7", total=4, imported=1, failed=3)
        assert alice.olm.inbound_group_store.get(ROOM_ID, good.sender_key, good.id)

    async def test_wrong_secret_storage_key(self, alice, aioresponse):
        self.mock_secret_storage(aioresponse)
        with pytest.raises(ValueError, match="secret storage key"):
            await alice.restore_key_backup_from_recovery_key(WRONG_RECOVERY_KEY)

        with pytest.raises(ValueError):
            await alice.restore_key_backup_from_recovery_key("no recovery key")

        with pytest.raises(ValueError, match="got 5 bytes"):
            await alice.restore_key_backup(b"short")

    async def test_not_set_up(self, alice, aioresponse):
        self.mock_secret_storage(aioresponse)
        aioresponse.get(
            account_data_url("m.megolm_backup.v1"), status=404, payload=NOT_FOUND
        )
        with pytest.raises(LocalProtocolError, match="No key backup decryption key"):
            await alice.restore_key_backup_from_recovery_key(RECOVERY_KEY)

        self.mock_version(aioresponse, status=404, payload=NOT_FOUND)
        with pytest.raises(LocalProtocolError, match="no key backup"):
            await alice.restore_key_backup(BACKUP_KEY)

        self.mock_version(aioresponse, algorithm="m.unknown")
        with pytest.raises(LocalProtocolError, match="m.unknown"):
            await alice.restore_key_backup(BACKUP_KEY)

        for auth_data in ({"public_key": "other"}, {}):
            self.mock_version(aioresponse, auth_data=auth_data)
            with pytest.raises(LocalProtocolError, match="doesn't belong"):
                await alice.restore_key_backup(BACKUP_KEY)

    async def test_request_errors(self, alice, aioresponse):
        error = {"errcode": "M_UNKNOWN", "error": "Broken"}

        for restore, secret in (
            (alice.restore_key_backup_from_recovery_key, RECOVERY_KEY),
            (alice.restore_key_backup_from_passphrase, PASSPHRASE),
        ):
            aioresponse.get(
                account_data_url("m.secret_storage.default_key"),
                status=500,
                payload=error,
            )
            assert isinstance(await restore(secret), GetAccountDataError)

        self.mock_secret_storage(aioresponse)
        aioresponse.get(
            account_data_url("m.megolm_backup.v1"), status=500, payload=error
        )
        response = await alice.restore_key_backup_from_recovery_key(RECOVERY_KEY)
        assert isinstance(response, ErrorResponse)

        self.mock_version(aioresponse, status=500, payload=error)
        response = await alice.restore_key_backup(BACKUP_KEY)
        assert isinstance(response, RoomKeysVersionError)

        self.mock_version(aioresponse)
        self.mock_keys(aioresponse, status=500, payload=error)
        response = await alice.restore_key_backup(BACKUP_KEY)
        assert isinstance(response, RoomKeysError)

    async def test_not_logged_in(self):
        client = AsyncClient("https://example.org", ALICE_ID)
        with pytest.raises(LocalProtocolError):
            await client.restore_key_backup(BACKUP_KEY)
        await client.close()
