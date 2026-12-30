# Copyright © 2026 Christian González <christian.gonzalez@nerdocs.at>
#
# Permission to use, copy, modify, and/or distribute this software for
# any purpose with or without fee is hereby granted, provided that the
# above copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
# SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER
# RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF
# CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
# CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""Server-side key backup primitives.

This module implements the client-side cryptography that is needed to restore
room keys from a Matrix `server-side key backup`_ which uses the
``m.megolm_backup.v1.curve25519-aes-sha2`` algorithm. Nothing in here performs
I/O; fetching the backup and storing the restored sessions is left to the
client.

.. warning::
    The backup is encrypted but not authenticated. Everyone who knows the
    public key of the backup, most notably the homeserver, can add sessions to
    it and claim an arbitrary sender for them. Restored sessions are therefore
    flagged as imported, events decrypted with them are never verified.

.. _server-side key backup: https://spec.matrix.org/v1.19/client-server-api/#server-side-key-backups
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import vodozemac
from jsonschema import ValidationError
from unpaddedbase64 import decode_base64

from ..schemas import Schemas, validate_json
from .sessions import InboundGroupSession

KEY_BACKUP_ALGORITHM = "m.megolm_backup.v1.curve25519-aes-sha2"
# The name of the secret that holds the decryption key in Secret Storage.
KEY_BACKUP_SECRET = "m.megolm_backup.v1"

_MEGOLM_ALGORITHM = "m.megolm.v1.aes-sha2"


@dataclass
class KeyBackupRestoreResult:
    """The outcome of a key backup restore.

    Sessions that are neither counted as imported nor as failed were already
    known.

    Attributes:
        version (str): The version of the backup.
        total (int): The number of sessions in the backup.
        imported (int): The number of sessions that were added to the store or
            that replaced a session which could decrypt fewer messages.
        failed (int): The number of sessions that couldn't be decrypted or
            that conflict with a known session.
    """

    version: str
    total: int
    imported: int
    failed: int


class BackupDecryptionKey:
    """The private key of a server-side key backup."""

    def __init__(self, key: bytes) -> None:
        """Create a decryption key.

        Raises ValueError if the key isn't 32 bytes long.
        """
        if len(key) != 32:
            raise ValueError(
                f"Invalid key backup decryption key: got {len(key)} bytes, "
                "expected 32."
            )

        self._decryption = vodozemac.PkDecryption.from_key(
            vodozemac.Curve25519SecretKey.from_bytes(key)
        )

    @classmethod
    def from_base64(cls, key: str) -> BackupDecryptionKey:
        """Create a decryption key from the encoding used in Secret Storage.

        Raises ValueError if the key is malformed.
        """
        return cls(decode_base64(key))

    @property
    def public_key(self) -> str:
        """The unpadded base64 encoded public key.

        It equals the ``public_key`` in the ``auth_data`` of the backup this
        key belongs to.
        """
        return self._decryption.public_key.to_base64()

    def decrypt_session(
        self, room_id: str, session_id: str, key_data: Any
    ) -> InboundGroupSession:
        """Decrypt a single session of the backup.

        The returned session is flagged as imported.

        Raises ValueError if the session is malformed, can't be decrypted,
        uses an unsupported algorithm or doesn't have the expected id.

        Args:
            room_id (str): The room the backup lists the session for.
            session_id (str): The id the backup lists the session under.
            key_data (Dict): The ``KeyBackupData`` object of the session.
        """
        try:
            validate_json(key_data, Schemas.key_backup_data)
            encrypted = key_data["session_data"]

            plaintext = self._decryption.decrypt(
                vodozemac.Message.from_base64(
                    ciphertext=encrypted["ciphertext"],
                    mac=encrypted["mac"],
                    ephemeral_key=encrypted["ephemeral"],
                )
            )
            data = json.loads(plaintext)
            validate_json(data, Schemas.key_backup_session_data)
        except ValidationError as e:
            # The string representation of the error would contain the keys.
            path = ".".join(str(p) for p in e.absolute_path) or "session"
            raise ValueError(
                f"Malformed session {session_id} of room {room_id} in the key "
                f"backup: invalid or incomplete {path}."
            ) from None
        except ValueError as e:
            raise ValueError(
                f"Can't decrypt session {session_id} of room {room_id} in the "
                f"key backup: {e}"
            ) from None

        if data["algorithm"] != _MEGOLM_ALGORITHM:
            raise ValueError(
                f"Unsupported algorithm {data['algorithm']} of session "
                f"{session_id} in the key backup."
            )

        session = InboundGroupSession.import_session(
            data["session_key"],
            data["sender_claimed_keys"]["ed25519"],
            data["sender_key"],
            room_id,
            data["forwarding_curve25519_key_chain"],
        )

        if session.id != session_id:
            raise ValueError(
                f"The key backup lists session {session.id} of room {room_id} "
                f"as {session_id}."
            )

        session.imported = True

        return session
