"""Decompression limit of verification operations (librnp 0.19.0)."""

import pytest

import rnp
from rnp.lib import _lib

requires_output_limit = pytest.mark.skipif(
    not _lib.features.get("have-rnp-op-verify-set-output-limit"),
    reason="needs librnp 0.19.0 or newer",
)

PLAINTEXT = b"x" * 1000


def sign(rpgp):
    key = rpgp.generate_eddsa_25519("limit@example.com", None)
    return rpgp.sign(key, rnp.Input.from_bytes(PLAINTEXT), compression=("ZIP", 6))


def verify(rpgp, message, limit):
    op = rnp.Verify.start(rpgp, rnp.Input.from_bytes(message), rnp.Output.to_null())
    assert op.output_limit is None
    op.output_limit = limit
    assert op.output_limit == limit
    op.finish()
    return op


@requires_output_limit
def test_output_limit_allows_small_message():
    rpgp = rnp.Rnp()
    message = sign(rpgp)
    verify(rpgp, message, 100000)


@requires_output_limit
def test_output_limit_rejects_decompression_bomb():
    rpgp = rnp.Rnp()
    message = sign(rpgp)
    with pytest.raises(rnp.RnpException):
        verify(rpgp, message, 10)


@requires_output_limit
def test_output_limit_zero_disables_limit():
    rpgp = rnp.Rnp()
    message = sign(rpgp)
    verify(rpgp, message, 0)
