# -*- coding: utf-8 -*-
"""BasicG2 user-key CHECK USER KEY domain separation (rc.11). FIDO slot 3 does not use these."""

USER_KEY_DOMAIN_GENERAL = b"Cryptnox/BasicG2/general-auth/v1"
USER_KEY_DOMAIN_SIGN = b"Cryptnox/BasicG2/sign-auth/v1"
USER_KEY_DOMAIN_MUSIG = b"Cryptnox/BasicG2/musig2-sign/v1"


def user_key_general_preimage(nonce: bytes) -> bytes:
    """
    Bytes the external user key signs (ECDSA/RSA with SHA-256) for general-auth
    (:func:`cryptnox_sdk_py.card.base.Base.user_key_challenge_response_open`).

    :param bytes nonce: 32 bytes from :func:`~cryptnox_sdk_py.card.base.Base.user_key_challenge_response_nonce`
    """
    return USER_KEY_DOMAIN_GENERAL + nonce


def user_key_sign_preimage(nonce: bytes, message: bytes, musig2: bool = False) -> bytes:
    """
    Bytes the external user key signs (ECDSA/RSA with SHA-256) for sign-auth
    (:func:`cryptnox_sdk_py.card.base.Base.user_key_signature_open`).

    :param bytes nonce: fresh 32 bytes from :func:`~cryptnox_sdk_py.card.base.Base.user_key_challenge_response_nonce`
    :param bytes message: the hash that will be signed (the 32-byte MuSig2 message
                          for ``musig2=True``)
    :param bool musig2: authorize a MuSig2 partial sign instead of a normal sign
    """
    return (USER_KEY_DOMAIN_MUSIG if musig2 else USER_KEY_DOMAIN_SIGN) + nonce + message
