# -*- coding: utf-8 -*-
"""
Host-side MuSig2 helpers for Cryptnox cards (applet 2.0).

The card keeps the secret key and nonces; the host aggregates public data:
keys, nonces and partial signatures. The result is a BIP-340 Schnorr
signature valid for the aggregate key.

Cryptnox runs *plain* MuSig2: every key gets a hashed KeyAgg coefficient
(the BIP-327 "second unique key gets coefficient 1" optimization is not
used), and keys are sorted before aggregation. Card and host share this
convention, so signing always agrees, but the aggregate key differs from a
strict BIP-327 implementation for the same keys.

Tweaking follows BIP-327 ``ApplyTweak``: plain tweaks (BIP-32) and X-only
tweaks (Taproot). The applet is tweak-agnostic and hard-codes ``gacc = 1``,
so the host must send the tweaked key and encode ``gacc`` in that key's
compression prefix.

Only public values pass through here, so plain integer arithmetic is fine.
"""
import hashlib
from typing import List, Optional, Sequence, Tuple, Union

from . import exceptions

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

Point = Optional[Tuple[int, int]]  # None is the point at infinity


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], -1, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return x, (lam * (p1[0] - x) - p1[1]) % P


def _mul(point: Point, scalar: int) -> Point:
    result = None
    for bit in bin(scalar % N)[2:]:
        result = _add(result, result)
        if bit == "1":
            result = _add(result, point)
    return result


def _neg(point: Point) -> Point:
    if point is None:
        return None
    return point[0], (P - point[1]) % P


def _decode(data: bytes) -> Tuple[int, int]:
    """Parse a 33-byte compressed or 65-byte uncompressed secp256k1 point."""
    if len(data) == 65 and data[0] == 0x04:
        x, y = int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big")
    elif len(data) == 33 and data[0] in (0x02, 0x03):
        x = int.from_bytes(data[1:], "big")
        y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
        if y % 2 != data[0] - 2:
            y = P - y
    else:
        raise exceptions.DataValidationException("Not a valid secp256k1 public key encoding")
    if x >= P or y >= P or (y * y - x * x * x - 7) % P:
        raise exceptions.DataValidationException("Point is not on the secp256k1 curve")
    return x, y


def _compressed(point: Point) -> bytes:
    if point is None:
        raise exceptions.DataValidationException("Point at infinity has no encoding")
    return bytes([2 + point[1] % 2]) + point[0].to_bytes(32, "big")


def _uncompressed(point: Point) -> bytes:
    if point is None:
        raise exceptions.DataValidationException("Point at infinity has no encoding")
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def xonly(compressed: bytes) -> bytes:
    """Drop the prefix byte from a 33-byte compressed point."""
    if len(compressed) != 33:
        raise exceptions.DataValidationException("Compressed public key must be 33 bytes")
    return compressed[1:]


def has_even_y(compressed: bytes) -> bool:
    """True when the compressed public key encodes an even-y point (prefix 0x02)."""
    if len(compressed) != 33 or compressed[0] not in (0x02, 0x03):
        raise exceptions.DataValidationException("Compressed public key must be 33 bytes")
    return compressed[0] == 0x02


def lift_x(x_bytes: bytes) -> bytes:
    """BIP-340 lift_x: x-coordinate to the even-y compressed point."""
    if len(x_bytes) != 32:
        raise exceptions.DataValidationException("X-only public key must be 32 bytes")
    return _compressed(_decode(b"\x02" + x_bytes))


def negate_compressed(pk33: bytes) -> bytes:
    """Negate a compressed point by flipping its parity prefix."""
    if len(pk33) != 33 or pk33[0] not in (0x02, 0x03):
        raise exceptions.DataValidationException("Compressed public key must be 33 bytes")
    prefix = 0x03 if pk33[0] == 0x02 else 0x02
    return bytes([prefix]) + pk33[1:]


def compressed_pubkey(card_response: bytes) -> bytes:
    """Normalise a card public-key response to 33-byte compressed form."""
    return _compressed(_decode(bytes(card_response)))


class KeyAggContext:
    """
    BIP-327 KeyAgg context: potentially tweaked aggregate key ``Q``, ``gacc``, ``tacc``.

    ``gacc`` is 1 or ``n-1`` (−1 mod n). ``tacc`` is the accumulated tweak.
    """

    def __init__(self, point: Point, gacc: int = 1, tacc: int = 0):
        if point is None:
            raise exceptions.DataValidationException("Aggregate key is the point at infinity")
        self._point = point
        self.gacc = gacc % N
        self.tacc = tacc % N

    @property
    def point(self) -> Tuple[int, int]:
        """Aggregate (tweaked) point ``Q`` as ``(x, y)``."""
        return self._point

    @property
    def pubkey(self) -> bytes:
        """33-byte compressed aggregate (tweaked) key ``Q``."""
        return _compressed(self._point)

    @property
    def xonly_pubkey(self) -> bytes:
        """32-byte x-only form of ``Q``."""
        return self.pubkey[1:]


def sort_keys(pubkeys: Sequence[bytes]) -> List[bytes]:
    """
    Compressed (33-byte) keys in the order the card loads and aggregates them.

    The applet hashes keys in arrival order and does not sort on-card, so the
    host must load this same sequence on every card.
    """
    return sorted(_compressed(_decode(bytes(pk))) for pk in pubkeys)


def key_agg_context(pubkeys: Sequence[bytes]) -> KeyAggContext:
    """Aggregate the signers' public keys into a BIP-327 KeyAgg context."""
    keys = sort_keys(pubkeys)
    key_list_hash = tagged_hash("KeyAgg list", b"".join(keys))
    agg = None
    for key in keys:
        coeff = int.from_bytes(tagged_hash("KeyAgg coefficient", key_list_hash + key), "big") % N
        agg = _add(agg, _mul(_decode(key), coeff))
    return KeyAggContext(agg, 1, 0)


def key_agg(pubkeys: Sequence[bytes]) -> bytes:
    """
    Aggregate the signers' public keys (plain MuSig2, sorted).

    :param pubkeys: Signers' public keys, compressed or uncompressed, any order
    :return: 33-byte compressed aggregate public key
    """
    return key_agg_context(pubkeys).pubkey


def apply_tweak(ctx: KeyAggContext, tweak: bytes, is_xonly: bool = False) -> KeyAggContext:
    """
    BIP-327 ``ApplyTweak``.

    :param ctx: context from :func:`key_agg_context` or a previous tweak
    :param tweak: 32-byte tweak ``t``
    :param is_xonly: True for an X-only (Taproot) tweak, False for a plain tweak
    """
    if len(tweak) != 32:
        raise exceptions.DataValidationException("Tweak must be 32 bytes")
    t = int.from_bytes(tweak, "big")
    if t >= N:
        raise exceptions.DataValidationException("Tweak is out of range")
    g = (N - 1) if is_xonly and ctx.point[1] % 2 else 1
    point = ctx.point if g == 1 else _neg(ctx.point)
    tweaked = _add(point, _mul(G, t))
    if tweaked is None:
        raise exceptions.DataValidationException("Tweaked aggregate key is the point at infinity")
    gacc = (g * ctx.gacc) % N
    tacc = (t + g * ctx.tacc) % N
    return KeyAggContext(tweaked, gacc, tacc)


def card_aggregate_key(ctx: KeyAggContext) -> bytes:
    """
    33-byte aggregate key to send to the card for partial signing.

    The applet hard-codes ``gacc = 1`` and reads the 0x02/0x03 prefix only to
    set BIP-327's ``g``. When this context's ``gacc`` is −1, flip the prefix so
    the card applies ``g = −1``. Negation leaves ``Q.x`` unchanged, so the
    challenge and any Taproot address stay the same.
    """
    pubkey = ctx.pubkey
    if ctx.gacc == 1:
        return pubkey
    if ctx.gacc == N - 1:
        return negate_compressed(pubkey)
    raise exceptions.DataValidationException("KeyAgg gacc must be 1 or -1")


def nonce_agg(nonces: Sequence[Tuple[bytes, bytes]]) -> Tuple[bytes, bytes]:
    """
    Sum the signers' public nonce pairs.

    :param nonces: (R1, R2) per signer, as returned by ``card.musig2_nonce_gen()``
    :return: (aggR1, aggR2), 65-byte uncompressed points as the card expects them
    """
    agg_r1 = agg_r2 = None
    for r1, r2 in nonces:
        agg_r1 = _add(agg_r1, _decode(bytes(r1)))
        agg_r2 = _add(agg_r2, _decode(bytes(r2)))
    # ponytail: an aggregate at infinity (probability ~2^-128) raises instead of using
    # BIP-327's 33-zero-byte encoding; the card takes uncompressed points only.
    return _uncompressed(agg_r1), _uncompressed(agg_r2)


def effective_nonce_x(agg_r1: bytes, agg_r2: bytes, aggpubkey_x: bytes, msg: bytes) -> bytes:
    """x-only final nonce ``R = aggR1 + b·aggR2`` from BIP-327."""
    r1, r2 = _decode(agg_r1), _decode(agg_r2)
    b = int.from_bytes(tagged_hash("MuSig/noncecoef", _compressed(r1) + _compressed(r2)
                                   + aggpubkey_x + msg), "big") % N
    return xonly(_compressed(_add(r1, _mul(r2, b))))


def _as_context(agg_pk: Union[bytes, KeyAggContext]) -> KeyAggContext:
    if isinstance(agg_pk, KeyAggContext):
        return agg_pk
    return KeyAggContext(_decode(bytes(agg_pk)), 1, 0)


def aggregate_signature(partial_sigs: Sequence[bytes], agg_r1: bytes, agg_r2: bytes,
                        agg_pk: Union[bytes, KeyAggContext], msg: bytes) -> bytes:
    """
    Combine the cards' partial signatures into a 64-byte BIP-340 signature.

    When ``agg_pk`` is a tweaked :class:`KeyAggContext`, the BIP-327
    ``e·g·tacc`` term is added. The cards already negate their nonces when
    ``R.y`` is odd, so the host does not negate ``s`` for that.

    :param partial_sigs: 32-byte partial signature from every signer
    :param agg_r1: aggregate R1 from :func:`nonce_agg`
    :param agg_r2: aggregate R2 from :func:`nonce_agg`
    :param agg_pk: aggregate key bytes from :func:`key_agg`, or a KeyAggContext
    :param msg: 32-byte message that was signed
    """
    ctx = _as_context(agg_pk)
    r1, r2 = _decode(agg_r1), _decode(agg_r2)
    b = int.from_bytes(tagged_hash("MuSig/noncecoef", _compressed(r1) + _compressed(r2)
                                   + ctx.xonly_pubkey + msg), "big") % N
    r = _add(r1, _mul(r2, b))
    nonce_x = _compressed(r)[1:]
    e = int.from_bytes(tagged_hash("BIP0340/challenge", nonce_x + ctx.xonly_pubkey + msg),
                       "big") % N
    g = 1 if ctx.point[1] % 2 == 0 else (N - 1)
    s = (sum(int.from_bytes(sig, "big") for sig in partial_sigs) + e * g * ctx.tacc) % N
    return nonce_x + s.to_bytes(32, "big")


def schnorr_verify(pubkey_x: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP-340 verification of ``sig`` over ``msg`` for the 32-byte x-only key."""
    if len(pubkey_x) != 32 or len(sig) != 64:
        return False
    try:
        pk = _decode(b"\x02" + pubkey_x)
    except exceptions.DataValidationException:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pubkey_x + msg), "big") % N
    point = _add(_mul(G, s), _mul(pk, N - e))
    return point is not None and point[1] % 2 == 0 and point[0] == r
