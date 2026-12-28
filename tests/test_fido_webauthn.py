import hashlib

import pytest

from cryptnox_sdk_py import exceptions
from cryptnox_sdk_py.card.basic_g1 import Basic
from cryptnox_sdk_py.enums import AuthType, KeyType, SlotIndex
from cryptnox_sdk_py.fido_webauthn import (
    fido_rp_id_hash,
    fido_webauthn_assertion_body,
    fido_webauthn_challenge_b64url,
    fido_webauthn_challenge_digest,
)


NONCE = bytes(range(32))
TX = b"\xbb" * 32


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
    card.serial_number = 0
    card.applet_version = [2, 0, 0]
    return card


def test_rp_id_hash():
    assert fido_rp_id_hash("example.com") == hashlib.sha256(b"example.com").digest()


def test_challenge_digest_and_b64url():
    digest = fido_webauthn_challenge_digest(NONCE, TX)
    assert digest == hashlib.sha256(NONCE + TX).digest()
    assert fido_webauthn_challenge_digest(NONCE) == hashlib.sha256(NONCE).digest()
    assert fido_webauthn_challenge_b64url(NONCE) != fido_webauthn_challenge_b64url(NONCE, TX)


def test_assertion_body_prefixes_two_byte_lengths():
    auth_data = b"\xaa" * 37
    client_data = b'{"type":"webauthn.get"}'
    sig = b"\xcc" * 70
    body = fido_webauthn_assertion_body(auth_data, client_data, sig)
    assert body[:2] == len(auth_data).to_bytes(2, "big")
    assert body[2:2 + len(auth_data)] == auth_data
    offset = 2 + len(auth_data)
    assert body[offset:offset + 2] == len(client_data).to_bytes(2, "big")
    offset += 2
    assert body[offset:offset + len(client_data)] == client_data
    assert body[offset + len(client_data):] == sig


def test_enrollment_still_uses_one_byte_cred_id_length():
    card = make_card()
    cred = b"\x11" * 16
    pub = b"\x04" + b"\x33" * 64
    card.user_key_add(SlotIndex.FIDO, "desc", pub, "123456789012", cred_id=cred)
    _, data, _ = card.connection.apdus[0]
    offset = 1 + 64
    assert data[offset] == len(cred)
    assert data[offset + 1:offset + 1 + len(cred)] == cred


def test_fido_general_auth_apdu_is_length_prefixed():
    card = make_card()
    auth_data = b"\xaa" * 37
    client_data = b'{"type":"webauthn.get"}'
    sig = b"\xcc" * 70
    assert card.user_key_fido_challenge_response_open(
        SlotIndex.FIDO, auth_data, client_data, sig
    )
    apdu, data, receive_long = card.connection.apdus[0]
    assert apdu == [0x80, 0xD6, 0x02, 0x00]
    assert receive_long is True
    tail = fido_webauthn_assertion_body(auth_data, client_data, sig)
    assert data == bytes([SlotIndex.FIDO.value]) + tail
    assert data[1:3] == len(auth_data).to_bytes(2, "big")


def test_fido_sign_auth_apdu_is_length_prefixed():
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
    assert data[1 + 32:1 + 32 + 2] == len(auth_data).to_bytes(2, "big")


def test_fido_sign_auth_r1_uses_p2():
    card = make_card()
    assert card.user_key_fido_signature_open(
        SlotIndex.FIDO, TX, b"\xaa" * 37, b'{"type":"webauthn.get"}', b"\xcc" * 70,
        key_type=KeyType.R1
    )
    apdu, _, _ = card.connection.apdus[0]
    assert apdu == [0x80, 0xD6, 0x00, 0x02]


def test_ec_slots_keep_bare_signature_path():
    card = make_card()
    assert card.user_key_challenge_response_open(SlotIndex.EC256R1, b"sig")
    apdu, data, receive_long = card.connection.apdus[0]
    assert apdu == [0x80, 0xD6, 0x02, 0x00]
    assert data == bytes([SlotIndex.EC256R1.value]) + b"sig"
    assert receive_long is False


def test_legacy_path_rejects_fido_slot():
    card = make_card()
    with pytest.raises(exceptions.DataValidationException, match="WebAuthn"):
        card.user_key_challenge_response_open(SlotIndex.FIDO, b"sig")
    with pytest.raises(exceptions.DataValidationException, match="WebAuthn"):
        card.user_key_signature_open(SlotIndex.FIDO, TX, b"sig")
    assert card.connection.apdus == []
