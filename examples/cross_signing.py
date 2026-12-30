#!/usr/bin/env python3

"""cross_signing.py A sample program to demo cross-signing.

# Objectives:
- Cross-sign the device of this program, so that other clients (e.g. Element)
    show it as verified
- Optionally verify another user by signing their master key

# Prerequisites:
- You must have matrix-nio and components for end-to-end encryption installed
- You must have a Matrix account. If its cross-signing keys were already set up
    by another client, have the recovery key ready. If the account has no
    cross-signing keys yet, this program creates them.

# Running the Program:
    `python cross_signing.py`

The login credentials and the encryption store, which includes the private
cross-signing keys, are written to the current directory. The program can be
run repeatedly, it reuses the same device.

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
    KeysDeviceSigningUploadAuthResponse,
    LocalProtocolError,
    LoginResponse,
)

# file to store credentials in case you want to run program multiple times
CONFIG_FILE = "cross_signing_credentials.json"
# directory to store persistent data for end-to-end encryption
STORE_PATH = "./cross_signing_store/"


def check(response):
    """Exit if a request failed, return the response otherwise."""
    if isinstance(response, ErrorResponse):
        sys.exit(f"Request failed: {response}")

    # A signature upload can succeed as a whole but reject single signatures.
    if getattr(response, "failures", None):
        sys.exit(f"The server rejected signatures: {response.failures}")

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
                getpass.getpass("Password: "), device_name="nio cross-signing"
            )
        )
    except BaseException:
        await client.close()
        raise

    write_credentials(homeserver, response)

    return client


async def query_keys(client: AsyncClient, user_id: str) -> None:
    """Fetch the device and cross-signing keys of a user."""
    client.users_for_key_query.add(user_id)
    check(await client.keys_query())


async def create_keys(client: AsyncClient) -> None:
    """Create and publish cross-signing keys for an account without any."""
    response = await client.bootstrap_cross_signing()

    # The server may ask for the password before it accepts the keys.
    if isinstance(response, KeysDeviceSigningUploadAuthResponse):
        response = await client.bootstrap_cross_signing(
            {
                "type": "m.login.password",
                "identifier": {"type": "m.id.user", "user": client.user_id},
                "password": getpass.getpass("Password, to upload the new keys: "),
                "session": response.session,
            }
        )

    if isinstance(response, KeysDeviceSigningUploadAuthResponse):
        sys.exit("The server didn't accept the password.")

    check(response)
    print("Created new cross-signing keys.")


async def sign_device(client: AsyncClient) -> None:
    """Get hold of the private cross-signing keys and sign our own device."""
    await query_keys(client, client.user_id)

    # True if we hold the private keys, e.g. from a previous run.
    if not client.is_user_verified(client.user_id):
        if client.user_id in client.user_identities:
            # Never replace existing keys, this would void the verification of
            # all the other devices of the account. Import them instead.
            print("The account already has cross-signing keys.")
            try:
                check(
                    await client.import_cross_signing_keys_from_recovery_key(
                        getpass.getpass("Recovery key: ")
                    )
                )
            except (ValueError, LocalProtocolError) as e:
                sys.exit(f"Importing the cross-signing keys failed: {e}")

            print("Imported the cross-signing keys.")
        else:
            await create_keys(client)

    check(await client.sign_own_device())


async def verify_user(client: AsyncClient, user_id: str) -> None:
    """Verify another user after comparing their master key."""
    await query_keys(client, user_id)

    if user_id not in client.user_identities:
        sys.exit(f"{user_id} has no cross-signing keys.")

    if not client.is_user_verified(user_id):
        master_key = client.user_identities[user_id].master_key.public_key
        print(f"Master key of {user_id}:")
        print(f"    {master_key}")

        # Compare the key over a trusted channel, e.g. in person.
        if input("Is this the key the user sees on their side? (y/N) ") != "y":
            return

        # Pass the key that was displayed, the user's identity may have been
        # replaced in the meantime.
        try:
            check(await client.verify_user(user_id, master_key))
        except LocalProtocolError as e:
            sys.exit(f"Verifying {user_id} failed: {e}")

        # Fetch the keys again to see what the server stored.
        await query_keys(client, user_id)

    print(f"{user_id} verified: {client.is_user_verified(user_id)}")

    for device in client.device_store.active_user_devices(user_id):
        print(f"    device {device.id} cross-signed: {device.cross_signed}")


async def main() -> None:
    client = await login()

    try:
        # Publish the keys of this device, they are what gets signed.
        if client.should_upload_keys:
            check(await client.keys_upload())

        if not await client.is_own_device_cross_signed():
            await sign_device(client)

        signed = await client.is_own_device_cross_signed()
        print(f"Device {client.device_id} cross-signed: {signed}")
        print(
            f"Our master key: {client.user_identities[client.user_id].master_key.public_key}"
        )

        user_id = input("User ID to verify (leave empty to skip): ")

        if user_id:
            await verify_user(client, user_id)
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
