import json
from pathlib import Path
from typing import Type

import pytest

from nio.responses import (
    DeleteDevicesAuthResponse,
    DevicesResponse,
    DiskDownloadResponse,
    DownloadError,
    DownloadResponse,
    ErrorResponse,
    GetAccountDataError,
    GetAccountDataResponse,
    JoinedMembersError,
    JoinedMembersResponse,
    JoinResponse,
    KeysClaimResponse,
    KeysDeviceSigningUploadAuthResponse,
    KeysDeviceSigningUploadError,
    KeysDeviceSigningUploadResponse,
    KeysQueryError,
    KeysQueryResponse,
    KeysSignaturesUploadError,
    KeysSignaturesUploadResponse,
    KeysUploadResponse,
    LoginError,
    LoginInfoResponse,
    LoginResponse,
    LogoutResponse,
    MemoryDownloadResponse,
    ProfileGetAvatarResponse,
    ProfileGetDisplayNameResponse,
    ProfileGetResponse,
    RegisterInteractiveResponse,
    RegisterResponse,
    RoomContextError,
    RoomContextResponse,
    RoomCreateResponse,
    RoomKeysError,
    RoomKeysResponse,
    RoomKeysVersionError,
    RoomKeysVersionResponse,
    RoomForgetResponse,
    RoomKeyRequestError,
    RoomKeyRequestResponse,
    RoomKnockResponse,
    RoomLeaveResponse,
    RoomMessagesResponse,
    RoomTypingResponse,
    SpaceGetHierarchyResponse,
    SyncError,
    SyncResponse,
    ThumbnailError,
    ThumbnailResponse,
    ToDeviceError,
    ToDeviceResponse,
    UploadResponse,
    _ErrorWithRoomId,
)

TEST_ROOM_ID = "!test:example.org"


def _load_response(filename):
    return json.loads(Path(filename).read_text())


class TestClass:
    def test_login_parse(self):
        parsed_dict = _load_response("tests/data/login_response.json")
        response = LoginResponse.from_dict(parsed_dict)
        assert isinstance(response, LoginResponse)

    def test_login_failure_parse(self):
        parsed_dict = _load_response("tests/data/login_response_error.json")
        response = LoginResponse.from_dict(parsed_dict)
        assert isinstance(response, LoginError)

    def test_login_failure_format(self):
        parsed_dict = _load_response("tests/data/login_invalid_format.json")
        response = LoginResponse.from_dict(parsed_dict)
        assert isinstance(response, ErrorResponse)

    def test_logout_parse(self):
        parsed_dict = _load_response("tests/data/logout_response.json")
        response = LogoutResponse.from_dict(parsed_dict)
        assert isinstance(response, LogoutResponse)

    def test_room_messages(self):
        parsed_dict = _load_response("tests/data/room_messages.json")
        response = RoomMessagesResponse.from_dict(parsed_dict, TEST_ROOM_ID)
        assert isinstance(response, RoomMessagesResponse)

    def test_keys_upload(self):
        parsed_dict = _load_response("tests/data/keys_upload.json")
        response = KeysUploadResponse.from_dict(parsed_dict)
        assert isinstance(response, KeysUploadResponse)

    def test_keys_query(self):
        parsed_dict = _load_response("tests/data/keys_query.json")
        response = KeysQueryResponse.from_dict(parsed_dict)
        assert isinstance(response, KeysQueryResponse)
        assert response.master_keys == {}
        assert response.self_signing_keys == {}
        assert response.user_signing_keys == {}

    def test_keys_query_cross_signing(self):
        parsed_dict = _load_response(
            "tests/data/cross_signing/keys_query_cross_signing.json"
        )
        response = KeysQueryResponse.from_dict(parsed_dict)
        assert isinstance(response, KeysQueryResponse)
        assert set(response.master_keys) == {"@alice:example.org", "@bob:example.org"}
        assert set(response.self_signing_keys) == set(response.master_keys)
        assert set(response.user_signing_keys) == {"@alice:example.org"}
        assert response.master_keys["@bob:example.org"]["usage"] == ["master"]

    def test_keys_query_invalid_cross_signing_key(self):
        parsed_dict = _load_response(
            "tests/data/cross_signing/keys_query_cross_signing.json"
        )
        # A malformed key is skipped when the response is handled, it doesn't
        # invalidate the whole response.
        del parsed_dict["master_keys"]["@bob:example.org"]["keys"]
        response = KeysQueryResponse.from_dict(parsed_dict)
        assert isinstance(response, KeysQueryResponse)

        parsed_dict["master_keys"]["@bob:example.org"] = "invalid"
        response = KeysQueryResponse.from_dict(parsed_dict)
        assert isinstance(response, KeysQueryError)

    def test_keys_device_signing_upload(self):
        response = KeysDeviceSigningUploadResponse.from_dict({})
        assert isinstance(response, KeysDeviceSigningUploadResponse)

        response = KeysDeviceSigningUploadResponse.from_dict(
            {"errcode": "M_FORBIDDEN", "error": "Key ID in use"}
        )
        assert isinstance(response, KeysDeviceSigningUploadError)

    def test_keys_device_signing_upload_auth(self):
        parsed_dict = _load_response("tests/data/cross_signing/uiaa_401.json")
        response = KeysDeviceSigningUploadAuthResponse.from_dict(parsed_dict)
        assert isinstance(response, KeysDeviceSigningUploadAuthResponse)
        assert response.session == "xxxxxxyz"
        assert response.flows == [{"stages": ["m.login.password"]}]

        # Only the flows are required by the spec.
        response = KeysDeviceSigningUploadAuthResponse.from_dict({"flows": []})
        assert isinstance(response, KeysDeviceSigningUploadAuthResponse)
        assert response.session is None
        assert response.params == {}

        response = KeysDeviceSigningUploadAuthResponse.from_dict({"session": "x"})
        assert isinstance(response, KeysDeviceSigningUploadError)

    def test_keys_signatures_upload(self):
        response = KeysSignaturesUploadResponse.from_dict({})
        assert isinstance(response, KeysSignaturesUploadResponse)
        assert response.failures == {}

        failures = {
            "@alice:example.org": {
                "DEVICEID": {"errcode": "M_INVALID_SIGNATURE", "error": "Invalid"}
            }
        }
        response = KeysSignaturesUploadResponse.from_dict({"failures": failures})
        assert isinstance(response, KeysSignaturesUploadResponse)
        assert response.failures == failures

        response = KeysSignaturesUploadResponse.from_dict(
            {"errcode": "M_FORBIDDEN", "error": "Forbidden"}
        )
        assert isinstance(response, KeysSignaturesUploadError)

        response = KeysSignaturesUploadResponse.from_dict({"failures": "invalid"})
        assert isinstance(response, KeysSignaturesUploadError)

    def test_room_keys_version(self):
        parsed_dict = {
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": {"public_key": "abcdefg", "signatures": {}},
            "count": 42,
            "etag": "anopaquestring",
            "version": "1",
        }
        response = RoomKeysVersionResponse.from_dict(parsed_dict)
        assert isinstance(response, RoomKeysVersionResponse)
        assert response.version == "1"
        assert response.algorithm == parsed_dict["algorithm"]
        assert response.auth_data == parsed_dict["auth_data"]
        assert response.count == 42
        assert response.etag == "anopaquestring"

        response = RoomKeysVersionResponse.from_dict(
            {"errcode": "M_NOT_FOUND", "error": "No current backup version"}
        )
        assert isinstance(response, RoomKeysVersionError)
        assert response.status_code == "M_NOT_FOUND"

    def test_room_keys(self):
        sessions = {"session1": {"session_data": {}}, "session2": "malformed"}
        response = RoomKeysResponse.from_dict(
            {
                "rooms": {
                    "!good:example.org": {"sessions": sessions},
                    "!no_sessions:example.org": {},
                    "!bad_sessions:example.org": {"sessions": []},
                    "!bad:example.org": None,
                }
            }
        )
        assert isinstance(response, RoomKeysResponse)
        assert response.rooms == {"!good:example.org": sessions}

        response = RoomKeysResponse.from_dict({"rooms": {}})
        assert isinstance(response, RoomKeysResponse)
        assert response.rooms == {}

        for parsed_dict in ({"errcode": "M_NOT_FOUND", "error": "Unknown"}, {}):
            response = RoomKeysResponse.from_dict(parsed_dict)
            assert isinstance(response, RoomKeysError)

    def test_get_account_data(self):
        parsed_dict = _load_response("tests/data/cross_signing/default_key.json")
        response = GetAccountDataResponse.from_dict(
            parsed_dict, "m.secret_storage.default_key"
        )
        assert isinstance(response, GetAccountDataResponse)
        assert response.event_type == "m.secret_storage.default_key"
        assert response.content == {"key": "nio_test_key"}

        response = GetAccountDataResponse.from_dict(
            {"errcode": "M_NOT_FOUND", "error": "Not found"},
            "m.secret_storage.default_key",
        )
        assert isinstance(response, GetAccountDataError)
        assert response.status_code == "M_NOT_FOUND"

    def test_keys_claim(self):
        parsed_dict = _load_response("tests/data/keys_claim.json")
        response = KeysClaimResponse.from_dict(parsed_dict, "!test:example.org")
        assert isinstance(response, KeysClaimResponse)

    def test_devices(self):
        parsed_dict = _load_response("tests/data/devices.json")
        response = DevicesResponse.from_dict(parsed_dict)
        assert isinstance(response, DevicesResponse)
        assert response.devices[0].id == "QBUAZIFURK"

    def test_delete_devices_auth(self):
        parsed_dict = _load_response("tests/data/delete_devices.json")
        response = DeleteDevicesAuthResponse.from_dict(parsed_dict)
        assert isinstance(response, DeleteDevicesAuthResponse)
        assert response.session == "xxxxxxyz"

    def test_joined_parse(self):
        parsed_dict = _load_response("tests/data/joined_members_response.json")
        response = JoinedMembersResponse.from_dict(parsed_dict, "!testroom")
        assert isinstance(response, JoinedMembersResponse)

    def test_joined_fail(self):
        parsed_dict = {}
        response = JoinedMembersResponse.from_dict(parsed_dict, "!testroom")
        assert isinstance(response, JoinedMembersError)

    def test_upload_parse(self):
        parsed_dict = _load_response("tests/data/upload_response.json")
        response = UploadResponse.from_dict(parsed_dict)
        assert isinstance(response, UploadResponse)

    @pytest.mark.parametrize(
        ("data", "response_class"),
        [
            (Path("tests/data/file_response").read_bytes(), MemoryDownloadResponse),
            (Path("tests/data/file_response"), DiskDownloadResponse),
        ],
    )
    def test_download(self, data, response_class: Type[DownloadResponse]):
        response = response_class.from_data(data, "image/png", "example.png")
        assert isinstance(response, response_class)
        assert response.body == data
        assert response.content_type == "image/png"
        assert response.filename == "example.png"

        data = _load_response("tests/data/limit_exceeded_error.json")
        response = response_class.from_data(data, "image/png")
        assert isinstance(response, DownloadError)
        assert response.status_code == data["errcode"]

        response = response_class.from_data("123", "image/png")
        assert isinstance(response, DownloadError)

    def test_thumbnail(self):
        data = Path("tests/data/file_response").read_bytes()
        response = ThumbnailResponse.from_data(data, "image/png")
        assert isinstance(response, ThumbnailResponse)
        assert response.body == data

        data = _load_response("tests/data/limit_exceeded_error.json")
        response = ThumbnailResponse.from_data(data, "image/png")
        assert isinstance(response, ThumbnailError)
        assert response.status_code == data["errcode"]

        response = ThumbnailResponse.from_data("123", "image/png")
        assert isinstance(response, ThumbnailError)

        response = ThumbnailResponse.from_data(b"5xx error", "text/html")
        assert isinstance(response, ThumbnailError)

    def test_sync_fail(self):
        parsed_dict = {}
        response = SyncResponse.from_dict(parsed_dict, 0)
        assert isinstance(response, SyncError)

    def test_sync_parse(self):
        parsed_dict = _load_response("tests/data/sync.json")
        response = SyncResponse.from_dict(parsed_dict)
        assert isinstance(response, SyncResponse)

    def test_keyshare_request(self):
        parsed_dict = {
            "errcode": "M_LIMIT_EXCEEDED",
            "error": "Too many requests",
            "retry_after_ms": 2000,
        }
        response = RoomKeyRequestResponse.from_dict(
            parsed_dict, "1", "1", TEST_ROOM_ID, "megolm.v1"
        )
        assert isinstance(response, RoomKeyRequestError)
        response = RoomKeyRequestResponse.from_dict(
            {}, "1", "1", TEST_ROOM_ID, "megolm.v1"
        )
        assert isinstance(response, RoomKeyRequestResponse)

    def test_get_profile(self):
        parsed_dict = _load_response("tests/data/get_profile_response.json")
        response = ProfileGetResponse.from_dict(parsed_dict)
        assert isinstance(response, ProfileGetResponse)
        assert response.other_info == {"something_else": 123}

    def test_get_displayname(self):
        parsed_dict = _load_response("tests/data/get_displayname_response.json")
        response = ProfileGetDisplayNameResponse.from_dict(parsed_dict)
        assert isinstance(response, ProfileGetDisplayNameResponse)

    def test_get_avatar(self):
        parsed_dict = _load_response("tests/data/get_avatar_response.json")
        response = ProfileGetAvatarResponse.from_dict(parsed_dict)
        assert isinstance(response, ProfileGetAvatarResponse)

    def test_to_device(self):
        message = "message"
        response = ToDeviceResponse.from_dict(
            {"error": "error", "errcode": "M_UNKNOWN"}, message
        )
        assert isinstance(response, ToDeviceError)
        response = ToDeviceResponse.from_dict({}, message)
        assert isinstance(response, ToDeviceResponse)

    def test_context(self):
        response = RoomContextResponse.from_dict(
            {"error": "error", "errcode": "M_UNKNOWN"}, TEST_ROOM_ID
        )
        assert isinstance(response, RoomContextError)
        assert response.room_id == TEST_ROOM_ID

        parsed_dict = _load_response("tests/data/context.json")
        response = RoomContextResponse.from_dict(parsed_dict, TEST_ROOM_ID)

        assert isinstance(response, RoomContextResponse)

        assert response.room_id == TEST_ROOM_ID
        assert not response.events_before
        assert len(response.events_after) == 1
        assert len(response.state) == 9

    def test_limit_exceeded_error(self):
        parsed_dict = _load_response("tests/data/limit_exceeded_error.json")

        response = ErrorResponse.from_dict(parsed_dict)
        assert isinstance(response, ErrorResponse)
        assert response.retry_after_ms == parsed_dict["retry_after_ms"]

        room_id = "!SVkFJHzfwvuaIEawgC:localhost"
        response2 = _ErrorWithRoomId.from_dict(parsed_dict, room_id)
        assert isinstance(response2, _ErrorWithRoomId)
        assert response.retry_after_ms == parsed_dict["retry_after_ms"]
        assert response2.room_id == room_id

    def test_room_create(self):
        parsed_dict = _load_response("tests/data/room_id.json")
        response = RoomCreateResponse.from_dict(parsed_dict)
        assert isinstance(response, RoomCreateResponse)

    def test_join(self):
        parsed_dict = _load_response("tests/data/room_id.json")
        response = JoinResponse.from_dict(parsed_dict)
        assert isinstance(response, JoinResponse)

    def test_knock(self):
        parsed_dict = _load_response("tests/data/room_id.json")
        response = RoomKnockResponse.from_dict(parsed_dict)
        assert isinstance(response, RoomKnockResponse)

    def test_room_leave(self):
        response = RoomLeaveResponse.from_dict({})
        assert isinstance(response, RoomLeaveResponse)

    def test_room_forget(self):
        response = RoomForgetResponse.from_dict({}, TEST_ROOM_ID)
        assert isinstance(response, RoomForgetResponse)

    def test_room_typing(self):
        response = RoomTypingResponse.from_dict({}, TEST_ROOM_ID)
        assert isinstance(response, RoomTypingResponse)

    def test_login_info(self):
        parsed_dict = _load_response("tests/data/login_info.json")
        response = LoginInfoResponse.from_dict(parsed_dict)
        assert isinstance(response, LoginInfoResponse)

    def test_space_get_hierarchy(self):
        parsed_dict = _load_response("tests/data/get_hierarchy_response.json")
        response = SpaceGetHierarchyResponse.from_dict(parsed_dict)
        assert isinstance(response, SpaceGetHierarchyResponse)

    def test_register(self):
        parsed_dict = _load_response("tests/data/register_response.json")
        response = RegisterResponse.from_dict(parsed_dict)
        assert isinstance(response, RegisterResponse)

    def test_register_interactive(self):
        parsed_dict = _load_response("tests/data/register_interactive_response.json")
        response = RegisterInteractiveResponse.from_dict(parsed_dict)
        assert isinstance(response, RegisterInteractiveResponse)
