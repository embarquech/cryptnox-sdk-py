# -*- coding: utf-8 -*-
"""BasicG2 user-key CHECK USER KEY domain separation (rc.11/rc.12). FIDO slot 3 does not use these."""

from . import exceptions
from .enums import KeyType

# Sign-auth domains are curve-suffixed: CHECK USER KEY P2=0 (K1) / P2=2 (R1).
USER_KEY_DOMAIN_GENERAL = b"Cryptnox/BasicG2/general-auth/v1"
USER_KEY_DOMAIN_SIGN_K1 = b"Cryptnox/BasicG2/sign-auth-k1/v1"
USER_KEY_DOMAIN_SIGN_R1 = b"Cryptnox/BasicG2/sign-auth-r1/v1"
USER_KEY_DOMAIN_SIGN = USER_KEY_DOMAIN_SIGN_K1  # default / legacy K1 alias
USER_KEY_DOMAIN_MUSIG = b"Cryptnox/BasicG2/musig2-sign/v1"

# CHECK USER KEY P2 for sign-auth (P1=0x00 / 0x10).
USER_KEY_SIGN_P2_K1 = 0x00
USER_KEY_SIGN_P2_MUSIG2 = 0x01
USER_KEY_SIGN_P2_R1 = 0x02


def user_key_general_preimage(nonce: bytes) -> bytes:
    """
    Bytes the external user key signs (ECDSA/RSA with SHA-256) for general-auth
    (:func:`cryptnox_sdk_py.card.base.Base.user_key_challenge_response_open`).

    :param bytes nonce: 32 bytes from :func:`~cryptnox_sdk_py.card.base.Base.user_key_challenge_response_nonce`
    """
    return USER_KEY_DOMAIN_GENERAL + nonce


def user_key_sign_p2(musig2: bool = False, key_type: KeyType = KeyType.K1) -> int:
    """
    CHECK USER KEY P2 for sign-auth: 0 = K1, 1 = MuSig2, 2 = R1.

    :param bool musig2: authorize a MuSig2 partial sign (K1 only)
    :param KeyType key_type: target curve of the following SIGN (K1 or R1)
    """
    key_type = KeyType(key_type)
    if musig2:
        if key_type != KeyType.K1:
            raise exceptions.DataValidationException("MuSig2 sign-auth is K1 only")
        return USER_KEY_SIGN_P2_MUSIG2
    if key_type == KeyType.K1:
        return USER_KEY_SIGN_P2_K1
    if key_type == KeyType.R1:
        return USER_KEY_SIGN_P2_R1
    raise exceptions.DataValidationException(
        f"Unsupported key type for user-key sign-auth: {key_type!r}")


def user_key_sign_preimage(nonce: bytes, message: bytes, musig2: bool = False,
                           key_type: KeyType = KeyType.K1) -> bytes:
    """
    Bytes the external user key signs (ECDSA/RSA with SHA-256) for sign-auth
    (:func:`cryptnox_sdk_py.card.base.Base.user_key_signature_open`).

    The domain follows CHECK USER KEY P2: K1 uses ``sign-auth-k1/v1``,
    R1 uses ``sign-auth-r1/v1``, MuSig2 uses ``musig2-sign/v1``.

    :param bytes nonce: fresh 32 bytes from :func:`~cryptnox_sdk_py.card.base.Base.user_key_challenge_response_nonce`
    :param bytes message: the hash that will be signed (the 32-byte MuSig2 message
                          for ``musig2=True``)
    :param bool musig2: authorize a MuSig2 partial sign instead of a normal sign
    :param KeyType key_type: target curve of the following SIGN (K1 default, or R1)
    """
    p2 = user_key_sign_p2(musig2, key_type)
    if p2 == USER_KEY_SIGN_P2_MUSIG2:
        domain = USER_KEY_DOMAIN_MUSIG
    elif p2 == USER_KEY_SIGN_P2_R1:
        domain = USER_KEY_DOMAIN_SIGN_R1
    else:
        domain = USER_KEY_DOMAIN_SIGN_K1
    return domain + nonce + message
