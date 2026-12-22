import pytest

from cryptnox_sdk_py import exceptions
from cryptnox_sdk_py.connection import Connection


class FakeReader:
    def __init__(self, sw):
        self.sw = sw

    def send(self, apdu):
        return [], *self.sw


def make_connection(sw, applet_version=None):
    conn = Connection.__new__(Connection)
    conn.debug = False
    conn.remote = False
    conn._reader = FakeReader(sw)
    conn._aes_key = b"\x11" * 32
    conn._mac_key = b"\x22" * 32
    conn._iv = conn._mac_iv = b"\x33" * 16
    conn.applet_version = list(applet_version) if applet_version else None
    return conn


@pytest.mark.parametrize("sw, exc_type, match", [
    ((0x6F, 0x01), exceptions.AppletSecurityException, "TRNG"),
    ((0x6F, 0x02), exceptions.AppletSecurityException, "nonce reuse"),
    ((0x6F, 0x03), exceptions.WipeException, "Duress wipe"),
])
def test_rc11_security_events_clear_session(sw, exc_type, match):
    conn = make_connection(sw, applet_version=[2, 0, 0])
    with pytest.raises(exc_type, match=match):
        conn.send_apdu([0x80, 0x20, 0x00, 0x00])
    assert conn._aes_key == b""


def test_rc11_crypto_errors_are_recoverable_input():
    conn = make_connection((0x6F, 0x13), applet_version=[2, 0, 0])
    with pytest.raises(exceptions.DataValidationException, match="NO_SUCH_ALGORITHM"):
        conn.send_apdu([0x80, 0x20, 0x00, 0x00])
    assert conn._aes_key == b"\x11" * 32


def test_other_6fxx_untouched_on_rc11():
    conn = make_connection((0x6F, 0x00), applet_version=[2, 0, 0])
    conn.send_apdu([0x80, 0x20, 0x00, 0x00])
    assert conn._aes_key == b"\x11" * 32


def test_legacy_applet_maps_6f03_as_crypto_not_wipe():
    conn = make_connection((0x6F, 0x03), applet_version=[1, 6, 1])
    with pytest.raises(exceptions.DataValidationException, match="NO_SUCH_ALGORITHM"):
        conn.send_apdu([0x80, 0x20, 0x00, 0x00])


def test_undecodable_scp_reply_drops_session():
    conn = make_connection((0x90, 0x00), applet_version=[2, 0, 0])
    conn._mac_counter = 0
    conn._open_secure_channel = lambda: None
    conn._encrypt = lambda apdu, data, rl: ([0] * 32, b"\x00" * 16)

    def bad_decode(rep, mac):
        raise exceptions.CryptnoxException("Error (SCP) : Error during decryption")

    conn._decode = bad_decode
    with pytest.raises(exceptions.CryptnoxException):
        conn.send_encrypted([0x80, 0x23, 0x01, 0x00], b"")
    assert conn._aes_key == b""
