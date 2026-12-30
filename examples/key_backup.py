#!/usr/bin/env python3

"""key_backup.py A sample program to demo restoring room keys.

# Objectives:
- Restore the room keys from the server-side key backup of an account
- Read messages that were sent before the device of this program existed

# Prerequisites:
- You must have matrix-nio and components for end-to-end encryption installed
- You must have a Matrix account with a key backup that was set up by another
    client (e.g. Element) and its recovery key

# Running the Program:
    `python key_backup.py`

The login credentials and the encryption store are written to the current
directory. The program can be run repeatedly, it reuses the same device.

"""

import asyncio
import getpass
import json
import os
import sys

from nio import (
    AsyncClient,
    AsyncClientConfig,
    ErrorResponse,
    LocalProtocolError,
    LoginResponse,
    MegolmEvent,
    RoomMessageText,
)

# file to store credentials in case you want to run program multiple times
CONFIG_FILE = "key_backup_credentials.json"
# directory to store persistent data for end-to-end encryption
STORE_PATH = "./key_backup_store/"


def check(response):
    """Exit if a request failed, return the response otherwise."""
    if isinstance(response, ErrorResponse):
        sys.exit(f"Request failed: {response}")

    return response


def read_credentials() -> dict:
    """Read the login credentials of a previous run."""
    with open(CONFIG_FILE) as f:
        return json.load(f)


def write_credentials(homeserver: str, response: LoginResponse) -> None:
    """Store the login credentials for the next run."""
    # The file holds an access token, only the current user may read it.
    with open(os.open(CONFIG_FILE, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
        json.dump(
            {
                "homeserver": homeserver,
                "user_id": response.user_id,
                "device_id": response.device_id,
                "access_token": response.access_token,
            },
            f,
        )


async def login() -> AsyncClient:
    """Log in with the stored credentials or, the first time, a password."""
    os.makedirs(STORE_PATH, exist_ok=True)
    client_config = AsyncClientConfig(encryption_enabled=True, store_sync_tokens=True)

    if os.path.exists(CONFIG_FILE):
        config = read_credentials()

        client = AsyncClient(
            config["homeserver"], store_path=STORE_PATH, config=client_config
        )
        client.restore_login(
            config["user_id"], config["device_id"], config["access_token"]
        )
        return client

    homeserver = input("Homeserver URL (e.g. https://matrix.example.org): ")
    user_id = input("Full user ID (e.g. @user:example.org): ")

    client = AsyncClient(
        homeserver, user_id, store_path=STORE_PATH, config=client_config
    )

    try:
        response = check(
            await client.login(
                getpass.getpass("Password: "), device_name="nio key backup"
            )
        )
    except BaseException:
        await client.close()
        raise

    write_credentials(homeserver, response)

    return client


async def restore(client: AsyncClient) -> None:
    """Restore the room keys, they are kept in the encryption store."""
    recovery_key = getpass.getpass("Recovery key (leave empty to skip): ")

    if not recovery_key:
        return

    try:
        result = check(await client.restore_key_backup_from_recovery_key(recovery_key))
    except (ValueError, LocalProtocolError) as e:
        sys.exit(f"Restoring the key backup failed: {e}")

    print(
        f"Key backup version {result.version}: {result.total} room keys, "
        f"{result.imported} imported, {result.failed} failed"
    )


async def print_messages(client: AsyncClient, room_id: str) -> None:
    """Print the most recent messages of a room."""
    response = check(await client.room_messages(room_id, limit=20))

    for event in reversed(response.chunk):
        if isinstance(event, RoomMessageText):
            print(f"{event.sender}: {event.body}")
        elif isinstance(event, MegolmEvent):
            print(f"{event.sender}: (unable to decrypt, no room key)")


async def main() -> None:
    client = await login()

    try:
        await restore(client)
        await print_messages(client, input("Room ID to read: "))
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
