# -*- coding: utf-8 -*-
"""
Helpers for BasicG2 slot-3 FIDO/WebAuthn user-key flows.

CHECK USER KEY for slot 3 expects a real WebAuthn assertion, not a bare
signature. The card re-hashes ``clientDataJSON`` itself and requires the
``challenge`` field to equal ``base64url(SHA-256(nonce))`` for general-auth,
or ``base64url(SHA-256(nonce ‖ txHash))`` for sign-auth, where ``nonce`` is
the 32-byte value from ``user_key_challenge_response_nonce`` (single-use).

On applet 2.0+ the card also stores ``SHA-256(rp.id)`` at enrollment: pass
:func:`fido_rp_id_hash` to ``user_key_add`` as ``rp_id_hash``.

Windows: opening the system security-key prompt between fetching the nonce and
sending the assertion makes the card drop the nonce (6985) when the reader is
open in shared mode, which is how this SDK opens it. Hold the card exclusively
(``SCardReconnect`` with ``SCARD_SHARE_EXCLUSIVE``) while the prompt is open.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Optional, Union


def fido_rp_id_hash(rp_id: str) -> bytes:
    """``SHA-256`` of the WebAuthn Relying Party ID (``rp.id``), 32 bytes."""
    return hashlib.sha256(rp_id.encode("utf-8")).digest()


def fido_webauthn_challenge_digest(nonce: bytes, tx_hash: Optional[bytes] = None) -> bytes:
    """
    Raw 32-byte digest bound into the WebAuthn ``challenge`` field.

    :param bytes nonce: 32 bytes from
        :func:`~cryptnox_sdk_py.card.base.Base.user_key_challenge_response_nonce`
    :param tx_hash: 32-byte transaction hash for sign-auth; omit for general-auth
    :type tx_hash: bytes or None
    """
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")
    if tx_hash is None:
        return hashlib.sha256(nonce).digest()
    if len(tx_hash) != 32:
        raise ValueError("tx_hash must be 32 bytes")
    return hashlib.sha256(nonce + tx_hash).digest()


def base64url_encode(data: bytes) -> str:
    """URL-safe Base64 without padding (WebAuthn convention)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fido_webauthn_challenge_b64url(nonce: bytes, tx_hash: Optional[bytes] = None) -> str:
    """Value for the ``challenge`` member of ``clientDataJSON``."""
    return base64url_encode(fido_webauthn_challenge_digest(nonce, tx_hash))


def fido_webauthn_assertion_body(
    authenticator_data: bytes,
    client_data_json: Union[bytes, str],
    signature: bytes,
) -> bytes:
    """
    Assertion tail sent to the card after the slot (and optional tx hash) bytes.

    Layout: ``adLen(2 BE) ‖ authenticatorData ‖ cdLen(2 BE) ‖ clientDataJSON ‖ signature``.
    Both authenticator data and client data are variable-length, so the 2-byte
    prefixes are required for the card to find the field boundaries. Enrollment
    of a credential ID still uses a 1-byte length; do not reuse that here.
    The applet reads each length, then the raw DER signature (it parses DER itself).
    """
    if isinstance(client_data_json, str):
        client_data_json = client_data_json.encode("utf-8")
    if not authenticator_data:
        raise ValueError("authenticator_data is required")
    if not client_data_json:
        raise ValueError("client_data_json is required")
    if not signature:
        raise ValueError("signature is required")
    if len(authenticator_data) > 0xFFFF or len(client_data_json) > 0xFFFF:
        raise ValueError("authenticator_data and client_data_json must fit in 2-byte lengths")
    return (len(authenticator_data).to_bytes(2, "big") + authenticator_data +
            len(client_data_json).to_bytes(2, "big") + client_data_json +
            signature)
