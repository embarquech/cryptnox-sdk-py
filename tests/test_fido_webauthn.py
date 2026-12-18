import hashlib

import pytest

from cryptnox_sdk_py import exceptions
from cryptnox_sdk_py.card.basic_g1 import Basic
from cryptnox_sdk_py.enums import AuthType, SlotIndex
from cryptnox_sdk_py.fido_webauthn import (
    FIDO_GENERAL_AUTH_TX_HASH,
    fido_rp_id_hash,
    fido_webauthn_assertion_body,
    fido_webauthn_challenge_b64url,
    fido_webauthn_challenge_digest,
)


NONCE = bytes(range(32))
TX = b"\xbb" * 32
PUK = "123456789012"


class FakeConnection:
    protected_commands = 0

    def __init__(self):
        self.apdus = []

    def send_encrypted(self, apdu, data, receive_long=False):
        self.apdus.append((apdu, bytes(data), receive_long))
        return b"\x01"


def make_card():
    card = Basic.__new__(Basic)
    card.connection = FakeConnection()
    card._data = bytearray(4)
    card._auth_type = AuthType.NO_AUTH
    card._user_key_grant = 0
    card.serial_number = 0
    card.applet_version = [2, 0, 0]
    return card


def test_rp_id_hash():
    assert fido_rp_id_hash("example.com") == hashlib.sha256(b"example.com").digest()


def test_challenge_digest_and_b64url():
    digest = fido_webauthn_challenge_digest(NONCE, TX)
    assert digest == hashlib.sha256(NONCE + TX).digest()
    assert fido_webauthn_challenge_b64url(NONCE, FIDO_GENERAL_AUTH_TX_HASH) == \
        fido_webauthn_challenge_b64url(NONCE)


def test_user_key_add_fido_frame():
    card = make_card()
    cred = b"\x11" * 16
    rp_hash = b"\x22" * 32
    pub = b"\x04" + b"\x33" * 64
    card.user_key_add(
        SlotIndex.FIDO, "desc", pub, PUK, cred_id=cred, rp_id_hash=rp_hash
    )
    apdu, data, _ = card.connection.apdus[0]
    assert apdu == [0x80, 0xD5, 0x00, 0x00]
    assert data.startswith(bytes([SlotIndex.FIDO.value]) + b"desc" + b"\x00" * 59)
    offset = 1 + 64
    assert data[offset] == len(cred)
    offset += 1 + len(cred)
    assert data[offset:offset + 65] == pub
    offset += 65
    assert data[offset:offset + 32] == rp_hash
    assert data[offset + 32:] == PUK.encode("ascii")


def test_fido_sign_auth_apdu():
    card = make_card()
    auth_data = b"\xaa" * 37
    client_data = b'{"type":"webauthn.get"}'
    sig = b"\xcc" * 70
    assert card.user_key_fido_signature_open(
        SlotIndex.FIDO, TX, auth_data, client_data, sig
    )
    apdu, data, receive_long = card.connection.apdus[0]
    assert apdu == [0x80, 0xD6, 0x00, 0x00]
    assert receive_long is True
    expected_tail = TX + fido_webauthn_assertion_body(auth_data, client_data, sig)
    assert data == bytes([SlotIndex.FIDO.value]) + expected_tail


def test_fido_general_auth_apdu():
    card = make_card()
    auth_data = b"\xaa" * 37
    client_data = b'{"type":"webauthn.get"}'
    sig = b"\xcc" * 70
    assert card.user_key_fido_challenge_response_open(
        SlotIndex.FIDO, auth_data, client_data, sig
    )
    apdu, data, _ = card.connection.apdus[0]
    assert apdu == [0x80, 0xD6, 0x02, 0x00]
    tail = fido_webauthn_assertion_body(auth_data, client_data, sig)
    assert data == bytes([SlotIndex.FIDO.value]) + tail


def test_ec_slot_rejects_legacy_path_on_fido():
    card = make_card()
    with pytest.raises(exceptions.DataValidationException, match="WebAuthn"):
        card.user_key_challenge_response_open(SlotIndex.FIDO, b"sig")
    with pytest.raises(exceptions.DataValidationException, match="WebAuthn"):
        card.user_key_signature_open(SlotIndex.FIDO, TX, b"sig")
