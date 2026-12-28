import pytest

from cryptnox_sdk_py import exceptions
from cryptnox_sdk_py.card import base
from cryptnox_sdk_py.card.basic_g1 import Basic
from cryptnox_sdk_py.enums import KeyType, SlotIndex

NONCE = bytes(range(32))
MSG = b"\xaa" * 32


class FakeConnection:
    protected_commands = 0

    def __init__(self, status=None):
        self.status = status
        self.apdus = []

    def send_encrypted(self, apdu, data):
        self.apdus.append((apdu, bytes(data)))
        if self.status:
            raise exceptions.GenericException(self.status)
        return b"\x01"


def make_card(status=None):
    card = Basic.__new__(Basic)  # skip SELECT/pairing
    card.connection = FakeConnection(status)
    return card


def test_domains_match_handover_lengths():
    assert len(base.USER_KEY_DOMAIN_GENERAL) == 32
    assert len(base.USER_KEY_DOMAIN_SIGN_K1) == 32
    assert len(base.USER_KEY_DOMAIN_SIGN_R1) == 32
    assert base.USER_KEY_DOMAIN_SIGN == base.USER_KEY_DOMAIN_SIGN_K1
    assert len(base.USER_KEY_DOMAIN_MUSIG) == 31


def test_preimages():
    assert base.user_key_general_preimage(NONCE) == b"Cryptnox/BasicG2/general-auth/v1" + NONCE
    assert base.user_key_sign_preimage(NONCE, MSG) == \
        b"Cryptnox/BasicG2/sign-auth-k1/v1" + NONCE + MSG
    assert base.user_key_sign_preimage(NONCE, MSG, key_type=KeyType.R1) == \
        b"Cryptnox/BasicG2/sign-auth-r1/v1" + NONCE + MSG
    assert base.user_key_sign_preimage(NONCE, MSG, musig2=True) == \
        b"Cryptnox/BasicG2/musig2-sign/v1" + NONCE + MSG


@pytest.mark.parametrize("musig2,key_type,p2", [
    (False, KeyType.K1, 0x00),
    (True, KeyType.K1, 0x01),
    (False, KeyType.R1, 0x02),
])
def test_signature_open_selects_domain_with_p2(musig2, key_type, p2):
    card = make_card()
    assert card.user_key_signature_open(
        SlotIndex.EC256R1, MSG, b"sig", musig2=musig2, key_type=key_type)
    apdu, data = card.connection.apdus[0]
    assert apdu == [0x80, 0xD6, 0x00, p2]
    assert data == bytes([SlotIndex.EC256R1.value]) + MSG + b"sig"  # nonce is never sent


def test_musig2_rejects_r1_target():
    with pytest.raises(exceptions.DataValidationException, match="K1 only"):
        base.user_key_sign_preimage(NONCE, MSG, musig2=True, key_type=KeyType.R1)


def test_signature_open_without_nonce_is_explained():
    card = make_card(status=[0x69, 0x85])
    with pytest.raises(exceptions.DataValidationException, match="fresh nonce"):
        card.user_key_signature_open(SlotIndex.EC256R1, MSG, b"sig")
