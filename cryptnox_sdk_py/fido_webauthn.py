# -*- coding: utf-8 -*-
"""
Helpers for BasicG2 rc.12+ slot-3 FIDO/WebAuthn user-key flows.

The card stores ``SHA-256(rpId)`` at enrollment and expects a real WebAuthn
assertion at CHECK USER KEY. The challenge inside ``clientDataJSON`` must be
``base64url(SHA-256(nonce ‖ txHash))`` where ``nonce`` is the 32-byte value
from ``user_key_challenge_response_nonce`` (single-use).
"""
from __future__ import annotations

import base64
import hashlib
from typing import Union

# txHash used for general-auth (P1=0x02) when no transaction is being authorized.
FIDO_GENERAL_AUTH_TX_HASH = bytes(32)


def fido_rp_id_hash(rp_id: str) -> bytes:
    """``SHA-256`` of the WebAuthn Relying Party ID (``rp.id``), 32 bytes."""
    return hashlib.sha256(rp_id.encode("utf-8")).digest()


def fido_webauthn_challenge_digest(nonce: bytes, tx_hash: bytes = FIDO_GENERAL_AUTH_TX_HASH) -> bytes:
    """
    Raw 32-byte digest bound into the WebAuthn ``challenge`` field.

    :param bytes nonce: 32 bytes from :func:`~cryptnox_sdk_py.card.base.Base.user_key_challenge_response_nonce`
    :param bytes tx_hash: transaction hash for sign-auth, or
                          :data:`FIDO_GENERAL_AUTH_TX_HASH` for general-auth
    """
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")
    if len(tx_hash) != 32:
        raise ValueError("tx_hash must be 32 bytes")
    return hashlib.sha256(nonce + tx_hash).digest()


def base64url_encode(data: bytes) -> str:
    """URL-safe Base64 without padding (WebAuthn convention)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fido_webauthn_challenge_b64url(nonce: bytes, tx_hash: bytes = FIDO_GENERAL_AUTH_TX_HASH) -> str:
    """Value for the ``challenge`` member of ``clientDataJSON``."""
    return base64url_encode(fido_webauthn_challenge_digest(nonce, tx_hash))


def fido_webauthn_assertion_body(
    authenticator_data: bytes,
    client_data_json: Union[bytes, str],
    signature: bytes,
) -> bytes:
    """
    Assertion tail sent to the card after the slot (and optional tx hash) bytes.

    Layout: ``authenticatorData ‖ clientDataJSON ‖ signature``
    """
    if isinstance(client_data_json, str):
        client_data_json = client_data_json.encode("utf-8")
    if not authenticator_data:
        raise ValueError("authenticator_data is required")
    if not client_data_json:
        raise ValueError("client_data_json is required")
    if not signature:
        raise ValueError("signature is required")
    return authenticator_data + client_data_json + signature
