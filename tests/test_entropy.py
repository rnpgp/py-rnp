"""Human-readable entropy encoding of librnp 0.19.0."""

import pytest

import rnp
from rnp.lib import _lib

requires_entropy = pytest.mark.skipif(
    not _lib.features.get("have-rnp-entropy-encode-human-readable"),
    reason="needs librnp 0.19.0 or newer",
)


@requires_entropy
def test_entropy_roundtrip_defaults():
    rpgp = rnp.Rnp()
    structured, flat = rpgp.entropy_encode_human_readable()
    assert structured is not None
    assert flat is not None
    # 256 bits of entropy in a 16-character alphabet is 64 characters
    assert len(flat) == 64
    assert " " in structured
    assert rpgp.entropy_decode_human_readable(structured) == flat
    assert rpgp.entropy_encoding_validate(structured) is True


@requires_entropy
def test_entropy_tamper_detected():
    rpgp = rnp.Rnp()
    structured, _ = rpgp.entropy_encode_human_readable()
    tampered = structured.replace("0", "1", 1)
    assert tampered != structured
    with pytest.raises(rnp.RnpException):
        rpgp.entropy_decode_human_readable(tampered)
    with pytest.raises(rnp.RnpException):
        rpgp.entropy_encoding_validate(tampered)


@requires_entropy
def test_entropy_custom_alphabet_and_params():
    rpgp = rnp.Rnp()
    alphabet = "0123456789HKNPWX"
    structured, flat = rpgp.entropy_encode_human_readable(
        alphabet=alphabet,
        entropy_bits=256,
        group_size=4,
        checksum_bits=16,
        checksum_id="!",
        separator="-",
    )
    assert len(flat) == 64
    assert set(flat) <= set(alphabet)
    assert (
        rpgp.entropy_decode_human_readable(
            structured,
            alphabet=alphabet,
            entropy_bits=256,
            group_size=4,
            checksum_bits=16,
            checksum_id="!",
            separator="-",
        )
        == flat
    )


@requires_entropy
def test_entropy_groups_may_be_reordered():
    rpgp = rnp.Rnp()
    structured, flat = rpgp.entropy_encode_human_readable()
    groups = structured.split(" ")
    assert len(groups) > 3
    groups[1], groups[2] = groups[2], groups[1]
    assert rpgp.entropy_decode_human_readable(" ".join(groups)) == flat


@requires_entropy
def test_entropy_invalid_parameters():
    rpgp = rnp.Rnp()
    # an alphabet size that is not a power of two
    with pytest.raises(rnp.RnpException):
        rpgp.entropy_encode_human_readable(alphabet="ABC")
    # a checksum longer than the SHA-256 digest it is taken from
    with pytest.raises(rnp.RnpException):
        rpgp.entropy_encode_human_readable(entropy_bits=512, checksum_bits=512)
