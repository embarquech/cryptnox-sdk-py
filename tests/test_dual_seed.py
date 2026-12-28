import pytest

from cryptnox_sdk_py import exceptions
from cryptnox_sdk_py.card.base import AuthType
from cryptnox_sdk_py.card.basic_g1 import Basic

PEER = b"\x04" + b"\x01" * 64 + b"\x30" * 8


class FakeConnection:
    def __init__(self, error=None):
        self.sent = []
        self.error = error

    def send_encrypted(self, apdu, data, receive_long=False):
        self.sent.append((apdu, bytes(data)))
        if self.error:
            raise self.error
        return PEER


def make_card(version=(2, 1, 0), error=None):
    card = Basic.__new__(Basic)  # skip SELECT
    card.connection = FakeConnection(error)
    card.applet_version = list(version)
    card._data = [0, 0x40]
    card.auth_type = AuthType.PIN
    return card


@pytest.mark.parametrize("restart, p2", [(False, 0x00), (True, 0xFF)])
def test_public_key_p2(restart, p2):
    card = make_card()
    assert card.dual_seed_public_key("1234", restart=restart) == PEER
    apdu, data = card.connection.sent[0]
    assert apdu == [0x80, 0xD0, 0x04, p2] and data == b"1234\0\0\0\0\0"


def test_load_legacy_wire_unchanged():
    card = make_card((2, 0, 0))
    card.dual_seed_load(PEER, "1234")
    assert card.connection.sent[0] == ([0x80, 0xD0, 0x05, 0x00], PEER + b"1234\0\0\0\0\0")
    assert card.valid_key


def test_load_host_entropy_prefixed():
    card = make_card()
    card.dual_seed_load(PEER, "1234", host_entropy=b"\xAA" * 32)
    assert card.connection.sent[0] == ([0x80, 0xD0, 0x05, 0x01], b"\xAA" * 32 + PEER + b"1234\0\0\0\0\0")


@pytest.mark.parametrize("call", [
    lambda c: c.dual_seed_public_key("1234", restart=True),
    lambda c: c.dual_seed_load(PEER, "1234", host_entropy=b"\xAA" * 32),
])
def test_new_p2_needs_applet_2_1(call):
    card = make_card((2, 0, 0))
    with pytest.raises(exceptions.AppletVersionException):
        call(card)
    assert card.connection.sent == []


def test_bad_host_entropy_length():
    card = make_card()
    with pytest.raises(exceptions.DataValidationException):
        card.dual_seed_load(PEER, "1234", host_entropy=b"\xAA" * 31)
    assert card.connection.sent == []


def test_load_6986_is_already_seeded():
    card = make_card(error=exceptions.GenericException(b"\x69\x86"))
    with pytest.raises(exceptions.KeyAlreadyGenerated):
        card.dual_seed_load(PEER, "1234")
