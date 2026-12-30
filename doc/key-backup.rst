Restoring room keys from the key backup
=======================================

A device can only decrypt messages whose room keys it received, which usually
are the ones that were sent after it logged in. Clients like Element therefore
upload their room keys, encrypted, to a `server-side key backup`_. nio can
restore the room keys from such a backup and decrypt older messages.

Restoring
---------

The decryption key of the backup is usually kept in Secret Storage, which is
unlocked with the recovery key or passphrase of the account, see
:doc:`cross-signing`::

    from nio import AsyncClient, ErrorResponse

    client = AsyncClient(
        "https://example.org", "@alice:example.org", store_path="./store/"
    )
    await client.login("hunter1")

    result = await client.restore_key_backup_from_recovery_key(
        "EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd"
    )
    # or: await client.restore_key_backup_from_passphrase("...")

    if isinstance(result, ErrorResponse):
        print(f"Restoring failed: {result}")
    else:
        print(f"Imported {result.imported} of {result.total} room keys")

``client.restore_key_backup()`` takes the decryption key of the backup itself,
if you have it from somewhere else.

A malformed or wrong recovery key raises ``ValueError``, as do passphrase key
derivation parameters that nio doesn't accept (see :doc:`cross-signing`). An
account without Secret Storage or key backup raises ``LocalProtocolError``.
Single room keys that can't be decrypted don't abort the restore, they are
counted in ``result.failed``.

Decrypting older messages
-------------------------

The restored room keys are saved in the encryption store.
``client.room_messages()`` and ``client.room_context()`` use them right away.
nio doesn't keep events it couldn't decrypt; if your application kept a
``MegolmEvent``, pass it to ``client.decrypt_event()`` after the restore.

Trust
-----

The backup is encrypted, but it doesn't prove where a room key came from: the
homeserver could add room keys of its own and claim an arbitrary sender. Events
that were decrypted with a restored room key are therefore never marked as
``verified``, even if the device of the sender is verified. This only changes
if the same room key is also received from the device of the sender. For the
same reason a restored room key only replaces a known one if it is an earlier
state of the same key.

The same applies to room keys that are imported from a file with
``client.import_keys()``.

Long-running clients
--------------------

- Restoring is a one-time download. New room keys are received during the sync
  as usual, the restore doesn't have to be repeated for them. It can be
  repeated at any time to fetch room keys that were added to the backup in the
  meantime, e.g. because the client was offline for too long.
- Neither the recovery key nor the backup expires. If the backup is replaced,
  clients usually store its new decryption key in Secret Storage, so the
  recovery key keeps working. If Secret Storage is reset, the new recovery key
  is needed.
- nio doesn't upload room keys. Room keys that only the nio device received
  aren't part of the backup, so keep the encryption store.
- The whole backup is downloaded with a single request. For a very large backup
  you may need to raise ``AsyncClientConfig.request_timeout``. Saving the room
  keys blocks the event loop, roughly a second for every thousand new keys.

Not implemented
---------------

- Creating or deleting a backup and uploading room keys to it.
- Fetching single room keys on demand.

.. _server-side key backup: https://spec.matrix.org/v1.19/client-server-api/#server-side-key-backups
