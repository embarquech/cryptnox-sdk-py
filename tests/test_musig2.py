import hashlib

import pytest

from cryptnox_sdk_py import exceptions, musig2
from cryptnox_sdk_py.card.basic_g1 import Basic

h = bytes.fromhex

# Values captured from a real 2-card run (applet 2.0.0, cards ...6660211698 and ...5114211698).
PK1 = h("03f06d439aec11f2d38db22a3fcc17dcd86bb0a908bae41ee0b878ce27e7b34307")
PK2 = h("02b09992d35f68c1d487bffbe2fd02c2c16d987454315b42da3cfb95e02333dfd3")
AGG_PK = h("03f69fe3a7fb926fcb9065d69a331b8cdb3eec71fc1a25714331626f20c24c6e00")
NONCES = [
    (h("02d4119d40e558b678858868e2f718734c71a1fbc8941e49045f9bc33588adc192"),
     h("02e5d409fd23f5f4a183964bd4da5383fae5742dc5d065e2f7000320d27d868c8f")),
    (h("0398791a691d9498fae28ff01e8b7a05707548395c05ebcbd986c90d6b17929ad9"),
     h("03df6fa0a2b12a03286fe1bca015722d2ee3e05a15d743274ffd21e73442a5cb89")),
]
AGG_R1_X = h("7d061c915ebcda52ac76cd47b7f49c2665217f3a719b370c5761511f978ede51")
AGG_R2_X = h("70694791ed2a8f6a257b101f0a31b1879141096912c0003328b0144040942b27")
PARTIALS = [h("5f7b885adbcc22197c66f1585a43192c3491e4017b3a688250efb298316502d3"),
            h("de5c0e81dbac382c46131698548444761238770d80d2af04e447aac2479a1d4d")]
MSG = hashlib.sha256(b"MuSig2 single-reader test").digest()
SIG = h("d78873c0856510297b81b5adc7dde3847c91b0fc94f50076224b75732ee4c935"
        "3dd796dcb7785a45c27a07f0aec75da38c1b7e284cc4774b7564fecda8c8dedf")
# Signature the interactive CLI produced with the same cards for: musig2 sign 2 -t "hellomusig2"
# (interactive mode kept the quotes, so they are part of the hashed text)
CLI_MSG = hashlib.sha256(b'"hellomusig2"').digest()
CLI_SIG = h("ae34c7763663292a5df4409bf5557d38a106105dc40fde63b08a7a1adf1c9ebd"
            "27f93e471f738162305151127efafcff0661fe5099f73fb45fbb41c5fee7e773")


def test_key_agg_matches_cards_and_ignores_order():
    assert musig2.key_agg([PK1, PK2]) == AGG_PK
    assert musig2.key_agg([PK2, PK1]) == AGG_PK


def test_key_agg_is_plain_musig2_not_bip327():
    # BIP-327 key_agg_vectors case [0, 1, 2]; plain MuSig2 deliberately differs from it
    keys = [h("02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"),
            h("03DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659"),
            h("023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66")]
    bip327 = h("90539EEDE565F5D054F32CC0C220126889ED1E5D193BAF15AEF344FE59D4610C")
    assert musig2.key_agg(keys)[1:] != bip327


def test_nonce_agg_matches_host_run():
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    assert agg_r1[0] == 4 and agg_r1[1:33] == AGG_R1_X
    assert agg_r2[0] == 4 and agg_r2[1:33] == AGG_R2_X


def test_aggregate_signature_reproduces_card_run_and_verifies():
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    sig = musig2.aggregate_signature(PARTIALS, agg_r1, agg_r2, AGG_PK, MSG)
    assert sig == SIG
    assert musig2.schnorr_verify(AGG_PK[1:], MSG, sig)
    assert not musig2.schnorr_verify(AGG_PK[1:], CLI_MSG, sig)


def test_cli_signature_verifies():
    assert musig2.schnorr_verify(AGG_PK[1:], CLI_MSG, CLI_SIG)


def test_schnorr_verify_bip340_vectors():
    # bitcoin/bips bip-0340/test-vectors.csv rows 0 (valid) and 5 (invalid: R has odd y)
    assert musig2.schnorr_verify(
        h("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"), b"\0" * 32,
        h("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
          "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"))
    assert not musig2.schnorr_verify(
        h("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34"),
        h("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"),
        h("6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769"
          "69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B"))


def test_bad_point_rejected():
    with pytest.raises(exceptions.DataValidationException):
        musig2.key_agg([b"\x02" + b"\xff" * 32])


class FakeConnection:
    def __init__(self, responses):
        self.sent, self.responses = [], list(responses)

    def send_encrypted(self, apdu, data, receive_long=False):
        self.sent.append((apdu, bytes(data)))
        return self.responses.pop(0) if self.responses else b""


def make_card(version=(2, 0, 0), responses=()):
    card = Basic.__new__(Basic)  # skip SELECT
    card.connection = FakeConnection(responses)
    card.applet_version = list(version)
    return card


def test_nonce_gen_apdu_and_split():
    card = make_card(responses=[NONCES[0][0] + NONCES[0][1]])
    assert card.musig2_nonce_gen() == NONCES[0]
    assert card.connection.sent == [([0x00, 0xC7, 0x00, 0x00], b"")]


def test_partial_sign_loads_sorted_keys_then_signs():
    card = make_card(responses=[b"", b"", PARTIALS[0]])
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    assert card.musig2_partial_sign([PK1, PK2], agg_r1, agg_r2, MSG) == PARTIALS[0]
    (load1, k1), (load2, k2), (sign, data) = card.connection.sent
    assert load1 == load2 == [0x00, 0xC8, 0x01, 0x00] and [k1, k2] == sorted([PK1, PK2])
    assert sign == [0x00, 0xC8, 0x02, 0x00]
    assert data == agg_r1 + agg_r2 + AGG_PK + MSG and len(data) == 195


def test_musig2_needs_applet_2():
    card = make_card(version=(1, 6, 1))
    with pytest.raises(exceptions.AppletVersionException):
        card.musig2_nonce_gen()
    assert card.connection.sent == []


def test_partial_sign_rejects_bad_message():
    card = make_card()
    with pytest.raises(exceptions.DataValidationException):
        card.musig2_partial_sign([PK1, PK2], b"\x04" * 65, b"\x04" * 65, b"short")
    assert card.connection.sent == []


def test_apply_tweak_plain_adds_t_times_g():
    ctx = musig2.key_agg_context([PK1, PK2])
    tweak = musig2.tagged_hash("test-tweak", AGG_PK)
    tweaked = musig2.apply_tweak(ctx, tweak, is_xonly=False)
    expected = musig2._compressed(
        musig2._add(ctx.point, musig2._mul(musig2.G, int.from_bytes(tweak, "big"))))
    assert tweaked.pubkey == expected
    assert tweaked.gacc == 1
    assert tweaked.tacc == int.from_bytes(tweak, "big") % musig2.N
    assert musig2.card_aggregate_key(tweaked) == tweaked.pubkey


def test_xonly_tweak_encodes_gacc_in_card_prefix():
    ctx = musig2.key_agg_context([PK1, PK2])
    tweak = musig2.tagged_hash("TapTweak", ctx.xonly_pubkey)
    tweaked = musig2.apply_tweak(ctx, tweak, is_xonly=True)
    card_key = musig2.card_aggregate_key(tweaked)
    # Internal-key parity decides gacc; Q.x is the same with either prefix.
    if musig2.has_even_y(ctx.pubkey):
        assert tweaked.gacc == 1
        assert card_key == tweaked.pubkey
    else:
        assert tweaked.gacc == musig2.N - 1
        assert card_key == musig2.negate_compressed(tweaked.pubkey)
    assert card_key[1:] == tweaked.xonly_pubkey


def test_partial_sign_sends_tweaked_card_key():
    card = make_card(responses=[b"", b"", PARTIALS[0]])
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    ctx = musig2.key_agg_context([PK1, PK2])
    tweak = musig2.tagged_hash("TapTweak", ctx.xonly_pubkey)
    tweaked = musig2.apply_tweak(ctx, tweak, is_xonly=True)
    assert card.musig2_partial_sign(
        [PK1, PK2], agg_r1, agg_r2, MSG, tweak=tweak, is_xonly=True) == PARTIALS[0]
    sign_data = card.connection.sent[-1][1]
    assert sign_data[130:163] == musig2.card_aggregate_key(tweaked)
    assert sign_data[130:163] != AGG_PK


def test_aggregate_signature_adds_tweak_term():
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    ctx = musig2.key_agg_context([PK1, PK2])
    assert musig2.aggregate_signature(PARTIALS, agg_r1, agg_r2, ctx, MSG) == SIG

    tweak = musig2.tagged_hash("TapTweak", ctx.xonly_pubkey)
    tweaked = musig2.apply_tweak(ctx, tweak, is_xonly=True)
    nonce_x = musig2.effective_nonce_x(agg_r1, agg_r2, tweaked.xonly_pubkey, MSG)
    challenge = musig2.tagged_hash(
        "BIP0340/challenge", nonce_x + tweaked.xonly_pubkey + MSG)
    e = int.from_bytes(challenge, "big") % musig2.N
    g = 1 if musig2.has_even_y(tweaked.pubkey) else musig2.N - 1
    s_agg = sum(int.from_bytes(part, "big") for part in PARTIALS) % musig2.N
    expected = nonce_x + ((s_agg + e * g * tweaked.tacc) % musig2.N).to_bytes(32, "big")
    assert musig2.aggregate_signature(PARTIALS, agg_r1, agg_r2, tweaked, MSG) == expected


def test_partial_sign_sends_pin_with_the_sign_command_only():
    card = make_card(responses=[b"", b"", PARTIALS[0]])
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    assert card.musig2_partial_sign([PK1, PK2], agg_r1, agg_r2, MSG, pin="1234") == PARTIALS[0]
    (_, key1), (_, key2), (apdu, data) = card.connection.sent
    assert [key1, key2] == sorted([PK1, PK2])
    assert apdu == [0x00, 0xC8, 0x02, 0x00]
    assert data == agg_r1 + agg_r2 + AGG_PK + MSG + b"1234" + bytes(5)


def test_partial_sign_rejects_bad_pin_before_sending():
    card = make_card()
    agg_r1, agg_r2 = musig2.nonce_agg(NONCES)
    with pytest.raises(exceptions.DataValidationException):
        card.musig2_partial_sign([PK1, PK2], agg_r1, agg_r2, MSG, pin="12a4")
    assert card.connection.sent == []
