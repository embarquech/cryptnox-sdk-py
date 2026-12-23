# -*- coding: utf-8 -*-
"""
This is a library for communicating with Cryptnox cards

See the README.md for API details and general information.
"""
from .card.base import Base as Card
from .user_key_auth import (
    USER_KEY_DOMAIN_GENERAL,
    USER_KEY_DOMAIN_MUSIG,
    USER_KEY_DOMAIN_SIGN,
    USER_KEY_DOMAIN_SIGN_K1,
    USER_KEY_DOMAIN_SIGN_R1,
    user_key_general_preimage,
    user_key_sign_p2,
    user_key_sign_preimage,
)
from .connection import Connection
from . import factory
from . import enums, exceptions
from .enums import SlotIndex, Derivation, KeyType, AuthType, SeedSource, Origin
from .fido_webauthn import (
    FIDO_GENERAL_AUTH_TX_HASH,
    base64url_encode,
    fido_rp_id_hash,
    fido_webauthn_assertion_body,
    fido_webauthn_challenge_b64url,
    fido_webauthn_challenge_digest,
)

__version__ = "1.0.4"

__all__ = [
    'Card',
    'Connection',
    'factory',
    '__version__',
    'enums',
    'exceptions',
    'SlotIndex',
    'Derivation',
    'KeyType',
    'AuthType',
    'SeedSource',
    'Origin',
    'user_key_general_preimage',
    'user_key_sign_p2',
    'user_key_sign_preimage',
    'USER_KEY_DOMAIN_GENERAL',
    'USER_KEY_DOMAIN_SIGN',
    'USER_KEY_DOMAIN_SIGN_K1',
    'USER_KEY_DOMAIN_SIGN_R1',
    'USER_KEY_DOMAIN_MUSIG',
    'FIDO_GENERAL_AUTH_TX_HASH',
    'base64url_encode',
    'fido_rp_id_hash',
    'fido_webauthn_assertion_body',
    'fido_webauthn_challenge_b64url',
    'fido_webauthn_challenge_digest',
]
