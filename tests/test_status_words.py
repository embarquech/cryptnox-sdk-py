"""Command-specific status words must reach the card method, not a global map."""
import pytest

from cryptnox_sdk_py import exceptions
from cryptnox_sdk_py.card.basic_g1 import Basic, _status_matches
from cryptnox_sdk_py.connection import Connection
from cryptnox_sdk_py.enums import AuthType, SlotIndex


class RaisingConnection:
    protected_commands = 0

    def __init__(self, status: bytes):
        self.status = status

    def send_encrypted(self, *args, **kwargs):
        raise exceptions.GenericException(self.status)


def make_card(status: bytes):
    card = Basic.__new__(Basic)
    card.connection = RaisingConnection(status)
    card.applet_version = [2, 0, 0]
    card.auth_type = AuthType.NO_AUTH
    return card


def test_status_matches_two_bytes():
    assert _status_matches(b"\x69\x85", 0x6985)
    assert not _status_matches(b"\x69\x85", 0x6A80)
    assert not _status_matches(0x6985, 0x6985)


def _bare_connection():
    conn = object.__new__(Connection)
    conn._reader = None
    conn._aes_key = b""
    conn._mac_key = b""
    return conn


def test_encrypted_path_leaves_command_specific_words_as_generic():
    conn = _bare_connection()
    for sw in (b"\x6a\x80", b"\x67\x00", b"\x69\x85"):
        with pytest.raises(exceptions.GenericException) as caught:
            conn._raise_for_encrypted_status(sw)
        assert caught.value.status == sw


def test_encrypted_path_still_maps_channel_wide_words():
    conn = _bare_connection()
    with pytest.raises(exceptions.ConnectionException):
        conn._raise_for_encrypted_status(b"\x69\x82")
    with pytest.raises(exceptions.PinException):
        conn._raise_for_encrypted_status(b"\x63\xc2")
    with pytest.raises(exceptions.FirmwareException):
        conn._raise_for_encrypted_status(b"\x6a\x82")


def test_plaintext_apdu_path_still_maps_those_words():
    """send_apdu has no command handler; the global table stays for it."""
    conn = _bare_connection()
    conn.applet_version = None
    with pytest.raises(exceptions.DataValidationException):
        conn._check_response_code(0x6A, 0x80)
    with pytest.raises(exceptions.DataValidationException):
        conn._check_response_code(0x67, 0x00)
    with pytest.raises(exceptions.PinAuthenticationException):
        conn._check_response_code(0x69, 0x85)


def test_user_key_info_maps_6985_to_secure_channel():
    card = make_card(b"\x69\x85")
    with pytest.raises(exceptions.SecureChannelException):
        card.user_key_info(SlotIndex.EC256R1)


def test_user_key_challenge_maps_6985_to_nonce_missing():
    card = make_card(b"\x69\x85")
    with pytest.raises(exceptions.DataValidationException, match="Nonce not found"):
        card.user_key_challenge_response_open(SlotIndex.EC256R1, b"\x00" * 64)


def test_check_user_key_maps_6a80_to_malformed_data():
    card = make_card(b"\x6a\x80")
    with pytest.raises(exceptions.DataValidationException, match="Malformed user-key data"):
        card.user_key_challenge_response_open(SlotIndex.EC256R1, b"\x00" * 64)
    with pytest.raises(exceptions.DataValidationException, match="Malformed user-key data"):
        card.user_key_signature_open(SlotIndex.EC256R1, b"\x00" * 32, b"\x00" * 64)


def test_user_key_add_and_delete_map_6a80_to_malformed_data():
    card = make_card(b"\x6a\x80")
    with pytest.raises(exceptions.DataValidationException, match="Malformed user-key data"):
        card.user_key_add(SlotIndex.EC256R1, "info", b"\x04" + b"\x00" * 64, "123456789012")
    with pytest.raises(exceptions.DataValidationException, match="Malformed user-key data"):
        card.user_key_delete(SlotIndex.EC256R1, "123456789012")


def test_verify_pin_maps_6700_and_does_not_open_on_other_errors():
    card = make_card(b"\x67\x00")
    with pytest.raises(exceptions.DataValidationException, match="Incorrect length"):
        card.verify_pin("1234")
    assert card.auth_type == AuthType.NO_AUTH

    card = make_card(b"\x69\x85")
    with pytest.raises(exceptions.PinAuthenticationException):
        card.verify_pin("1234")
    assert card.auth_type == AuthType.NO_AUTH

    card = make_card(b"\x6f\x00")
    with pytest.raises(exceptions.GenericException):
        card.verify_pin("1234")
    assert card.auth_type == AuthType.NO_AUTH
