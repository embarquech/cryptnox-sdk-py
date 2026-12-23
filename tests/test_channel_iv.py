"""The initial channel IV must follow the applet generation.

2.0.0+ derive it from Kenc; 1.6.x were never changed and still expect the
fixed 0x01 IV. A mismatch is silent -- the MAC covers the ciphertext, so the
card accepts the command and decrypts its first block to garbage.
"""

from cryptnox_sdk_py import connection as connection_module


def _bare_connection(applet_version):
    conn = object.__new__(connection_module.Connection)
    conn._reader = None            # __init__ skipped; __del__ still looks for it
    conn._aes_key = bytes(range(32))
    conn._mac_key = bytes(32)      # __del__ wipes both; keep it whole
    conn.applet_version = applet_version
    return conn


def test_legacy_applet_keeps_the_fixed_iv():
    for version in ([1, 6, 2], [1, 6, 0]):
        assert _bare_connection(version)._initial_iv == bytes([1] * 16)


def test_applet_2_derives_the_iv_from_kenc():
    for version in ([2, 0, 0], [2, 1, 0]):
        conn = _bare_connection(version)
        assert conn._initial_iv == conn._aes_key[:16]


def test_unknown_version_falls_back_to_legacy():
    """Fail safe: an unread version must not hand a 1.6.x card a 2.0 IV."""
    for version in (None, []):
        assert _bare_connection(version)._initial_iv == bytes([1] * 16)
