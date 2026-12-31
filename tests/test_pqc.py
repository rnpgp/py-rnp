"""Post-quantum cryptography and RFC 9580 version 6 keys.

The algorithm names and the public key algorithm code points used here are
the ones of librnp 0.19.0, see include/repgp/repgp_def.h and the
RNP_ALGNAME_* macros of include/rnp/rnp.h in rnpgp/rnp. RFC 9980 assigns
the code points 30 to 36; the code points 37 to 44 belong to the
Internet-Draft draft-ietf-openpgp-nist-bp-comp and are not part of RFC 9980.
librnp 0.18.1 used other names and the provisional code points 105 to 119 for
the composite algorithms, so post-quantum keys written by librnp 0.18.x are
skipped with a message by librnp 0.19.0 and have to be generated again. Also,
version 6 signatures over documents made by librnp 0.18.x fail verification
in librnp 0.19.0.

The tests need a librnp build with -DENABLE_PQC=On and
-DENABLE_CRYPTO_REFRESH=On, and a crypto backend that supports the
algorithms, and are skipped otherwise.

The files in tests/data/keys/pqc/ are the version 6 ML-DSA-65 + Ed25519
sample key, message and signature of draft-ietf-openpgp-pqc, as shipped in
the test data of rnpgp/rnp.
"""

import pytest

import rnp

PQC_DATA = "tests/data/keys/pqc/"

# Public key algorithm code points of librnp 0.19.0 (PGP_PKA_* in repgp_def.h).
# RFC 9980 assigns the values 30 to 36 only; the values 37 to 44 belong to the
# Internet-Draft draft-ietf-openpgp-nist-bp-comp (the NIST and Brainpool
# composite combinations), which is not part of RFC 9980.
PUBLIC_KEY_CODE_POINTS = {
    "ED25519": 27,
    "ML-DSA-65+ED25519": 30,
    "ML-DSA-87+ED448": 31,
    "SLH-DSA-SHAKE-128s": 32,
    "SLH-DSA-SHAKE-128f": 33,
    "SLH-DSA-SHAKE-256s": 34,
    "ML-KEM-768+X25519": 35,
    "ML-KEM-1024+X448": 36,
    "ML-KEM-768+ECDH-P384": 37,
    "ML-KEM-1024+ECDH-P521": 38,
    "ML-KEM-768+ECDH-BP384": 39,
    "ML-KEM-1024+ECDH-BP512": 40,
    "ML-DSA-65+ECDSA-P384": 41,
    "ML-DSA-87+ECDSA-P521": 42,
    "ML-DSA-65+ECDSA-BP384": 43,
    "ML-DSA-87+ECDSA-BP512": 44,
}

COMPOSITE_ALGORITHMS = [
    alg for alg, code in PUBLIC_KEY_CODE_POINTS.items() if 30 <= code <= 44
]

# (signing primary key algorithm, encryption subkey algorithm) pairs, as in
# test_ffi_pqc_gen_enc_sign of librnp.
COMPOSITE_KEYS = [
    ("ML-DSA-65+ED25519", "ML-KEM-768+X25519"),
    ("ML-DSA-87+ED448", "ML-KEM-1024+X448"),
    ("ML-DSA-65+ECDSA-P384", "ML-KEM-768+ECDH-P384"),
    ("ML-DSA-87+ECDSA-P521", "ML-KEM-1024+ECDH-P521"),
    ("ML-DSA-65+ECDSA-BP384", "ML-KEM-768+ECDH-BP384"),
    ("ML-DSA-87+ECDSA-BP512", "ML-KEM-1024+ECDH-BP512"),
    ("SLH-DSA-SHAKE-128f", "ML-KEM-768+X25519"),
    ("SLH-DSA-SHAKE-128s", "ML-KEM-768+X25519"),
    ("SLH-DSA-SHAKE-256s", "ML-KEM-1024+X448"),
]

# Public key algorithm names of librnp 0.18.1 that librnp 0.19.0 does not have.
REMOVED_ALGORITHMS = [
    "ML-KEM-768+ECDH-P256",
    "ML-KEM-1024+ECDH-P384",
    "ML-KEM-768+ECDH-BP256",
    "ML-KEM-1024+ECDH-BP384",
    "ML-DSA-65+ECDSA-P256",
    "ML-DSA-87+ECDSA-P384",
    "ML-DSA-65+ECDSA-BP256",
    "ML-DSA-87+ECDSA-BP384",
    "SLH-DSA-SHA2",
    "SLH-DSA-SHAKE",
]

PLAINTEXT = b"post-quantum test data"

PKESK = "Public-Key Encrypted Session Key"
SKESK = "Symmetric-Key Encrypted Session Key"


def supports(alg):
    return rnp.supports("public key algorithm", alg)


def skip_unless(condition, reason):
    return pytest.mark.skipif(not condition, reason=reason)


# The composite algorithms other than ML-KEM-768+X25519 exist in librnp 0.19.0
# only, and only in a build with both post-quantum cryptography and the
# crypto refresh enabled.
requires_librnp_0190_pqc = skip_unless(
    supports("ML-KEM-768+ECDH-P384") and supports("SLH-DSA-SHAKE-128f"),
    "needs librnp 0.19.0 with post-quantum cryptography and the crypto refresh",
)
requires_v6 = skip_unless(
    rnp.check("have-rnp-op-generate-set-v6-key"),
    "needs a librnp build with the crypto refresh",
)
requires_mldsa65_kem768 = skip_unless(
    supports("ML-DSA-65+ED25519")
    and supports("ML-KEM-768+X25519")
    and supports("ML-KEM-768+ECDH-P384"),
    "needs librnp 0.19.0 with post-quantum cryptography",
)

COMPOSITE_PARAMS = [
    pytest.param(
        primary,
        subkey,
        marks=skip_unless(
            supports(primary) and supports(subkey),
            f"the crypto backend does not support {primary} and {subkey}",
        ),
    )
    for primary, subkey in COMPOSITE_KEYS
]


def generate_v4_key(rpgp, primary, subkey, userid="pqc-test"):
    key = rpgp.generate(userid, None, primary, 0, None, subkey, 0, None)
    return rpgp.find_key_by_fingerprint(key.fingerprint())


def generate_v6_key(rpgp, primary, subkey, userid="pqc-v6-test"):
    op = rnp.Generate.start(rpgp, primary)
    op.uid = userid
    assert not op.v6
    op.v6 = True
    assert op.v6
    key = op.finish()

    op = rnp.Generate.start_subkey(rpgp, key, subkey)
    assert not op.v6
    op.v6 = True
    assert op.v6
    op.finish()
    return rpgp.find_key_by_fingerprint(key.fingerprint())


def public_key_packets(key):
    """Packets of the binary public key export: key, signatures, userid, subkey."""
    return rnp.parse(
        rnp.Input.from_bytes(key.export_public(armored=False, include_subkeys=True))
    )


def packet_of(pkts, tag):
    return next(pkt for pkt in pkts if pkt["header"]["tag.str"] == tag)


def verify_message(rpgp, message, algorithm):
    outp = rnp.Output.to_bytes()
    verify = rpgp.verify(rnp.Input.from_bytes(message), outp)
    signatures = list(verify.signatures())
    assert [s.alg() for s in signatures] == [algorithm]
    assert [s.status() for s in signatures] == [0]
    assert outp.bytes() == PLAINTEXT


def assert_key_structure(key, primary, subkey, version):
    primary_code = PUBLIC_KEY_CODE_POINTS[primary]
    subkey_code = PUBLIC_KEY_CODE_POINTS[subkey]
    assert key.is_primary()
    assert key.alg() == primary
    assert key.can_sign()
    assert list(key.userids())
    subkeys = list(key.subkeys())
    assert len(subkeys) == 1
    assert subkeys[0].is_sub()
    assert subkeys[0].alg() == subkey
    assert subkeys[0].can_encrypt()

    pkts = public_key_packets(key)
    key_packet = packet_of(pkts, "Public Key")
    subkey_packet = packet_of(pkts, "Public Subkey")
    assert key_packet["version"] == version
    assert key_packet["algorithm"] == primary_code
    assert subkey_packet["version"] == version
    assert subkey_packet["algorithm"] == subkey_code
    # the self-signatures are made with the primary key algorithm
    signatures = [pkt for pkt in pkts if pkt["header"]["tag.str"] == "Signature"]
    assert signatures
    for pkt in signatures:
        assert pkt["version"] == version
        assert pkt["algorithm"] == primary_code


def assert_sign_verify(rpgp, key, primary):
    primary_code = PUBLIC_KEY_CODE_POINTS[primary]
    signature = rpgp.sign_detached(key, rnp.Input.from_bytes(PLAINTEXT))
    sig_packet = rnp.parse(rnp.Input.from_bytes(signature))[0]
    assert sig_packet["algorithm"] == primary_code
    rpgp.verify_detached(
        rnp.Input.from_bytes(PLAINTEXT), rnp.Input.from_bytes(signature)
    )

    verify_message(rpgp, rpgp.sign(key, rnp.Input.from_bytes(PLAINTEXT)), primary)


def assert_encrypt_decrypt(rpgp, key, subkey_code, pkesk_version=3):
    encrypted = rpgp.encrypt(rnp.Input.from_bytes(PLAINTEXT), key)
    pkesk = packet_of(rnp.parse(rnp.Input.from_bytes(encrypted)), PKESK)
    assert pkesk["version"] == pkesk_version
    assert pkesk["algorithm"] == subkey_code
    assert rpgp.decrypt(rnp.Input.from_bytes(encrypted)) == PLAINTEXT


def assert_encrypt_and_sign(rpgp, key, primary):
    encrypted = rpgp.encrypt_and_sign(rnp.Input.from_bytes(PLAINTEXT), key, key)
    assert rpgp.decrypt(rnp.Input.from_bytes(encrypted)) == PLAINTEXT
    verify_message(rpgp, encrypted, primary)


@requires_librnp_0190_pqc
def test_pqc_algorithm_names():
    features = rnp.features("public key algorithm")
    for alg in COMPOSITE_ALGORITHMS:
        assert alg in features
        assert supports(alg)
    for alg in REMOVED_ALGORITHMS:
        assert alg not in features
        assert not supports(alg)


@requires_librnp_0190_pqc
def test_pqc_removed_algorithm_names_rejected():
    rpgp = rnp.Rnp()
    for alg in REMOVED_ALGORITHMS:
        with pytest.raises(rnp.RnpException):
            rnp.Generate.start(rpgp, alg)
        with pytest.raises(rnp.RnpException):
            rpgp.generate("removed", None, alg, 0, None)


@requires_mldsa65_kem768
def test_pqc_composite_v4_key():
    """Version 4 keys may use ML-KEM-768+X25519 as the only post-quantum composite."""
    rpgp = rnp.Rnp()
    key = generate_v4_key(rpgp, "ED25519", "ML-KEM-768+X25519")
    assert_key_structure(key, "ED25519", "ML-KEM-768+X25519", 4)
    assert_sign_verify(rpgp, key, "ED25519")
    assert_encrypt_decrypt(rpgp, key, PUBLIC_KEY_CODE_POINTS["ML-KEM-768+X25519"])
    assert_encrypt_and_sign(rpgp, key, "ED25519")

    # the key survives a binary export and import
    fingerprint = key.fingerprint()
    public = key.export_public(armored=False, include_subkeys=True)
    secret = key.export_secret(armored=False, include_subkeys=True)
    other = rnp.Rnp()
    other.import_keys(rnp.Input.from_bytes(public))
    other.import_keys(rnp.Input.from_bytes(secret))
    imported = other.find_key_by_fingerprint(fingerprint)
    assert imported.has_secret_key()
    assert imported.alg() == "ED25519"
    assert [k.alg() for k in imported.subkeys()] == ["ML-KEM-768+X25519"]
    assert_sign_verify(other, imported, "ED25519")
    assert_encrypt_decrypt(other, imported, PUBLIC_KEY_CODE_POINTS["ML-KEM-768+X25519"])


@requires_librnp_0190_pqc
@requires_v6
@pytest.mark.parametrize("primary, subkey", COMPOSITE_PARAMS)
def test_pqc_composite_v6_key(primary, subkey):
    """Version 6 keys with the post-quantum composites: generate, sign, encrypt."""
    subkey_code = PUBLIC_KEY_CODE_POINTS[subkey]
    rpgp = rnp.Rnp()
    key = generate_v6_key(rpgp, primary, subkey)
    assert_key_structure(key, primary, subkey, 6)
    assert_sign_verify(rpgp, key, primary)
    # without the switch the PKESK version stays at 3, also for version 6 keys
    assert_encrypt_decrypt(rpgp, key, subkey_code, 3)
    assert_encrypt_and_sign(rpgp, key, primary)

    # version 6 PKESK packets, which produce a version 2 SEIPD packet
    outp = rnp.Output.to_bytes()
    op = rnp.Encrypt.start(rpgp, rnp.Input.from_bytes(PLAINTEXT), outp)
    assert not op.pkesk_v6
    op.pkesk_v6 = True
    assert op.pkesk_v6
    op.add_recipient(key)
    op.finish()
    encrypted = outp.bytes()
    pkesk = packet_of(rnp.parse(rnp.Input.from_bytes(encrypted)), PKESK)
    assert pkesk["version"] == 6
    assert pkesk["algorithm"] == subkey_code
    assert rpgp.decrypt(rnp.Input.from_bytes(encrypted)) == PLAINTEXT


@requires_v6
@requires_mldsa65_kem768
def test_pqc_v6_key_export_import():
    """Export version 6 keys in binary form and import them into another keyring."""
    rpgp = rnp.Rnp()
    key = generate_v6_key(rpgp, "ML-DSA-65+ED25519", "ML-KEM-768+X25519")
    assert_key_structure(key, "ML-DSA-65+ED25519", "ML-KEM-768+X25519", 6)
    fingerprint = key.fingerprint()
    subkey_fingerprint = next(key.subkeys()).fingerprint()

    public = key.export_public(armored=False, include_subkeys=True)
    secret = key.export_secret(armored=False, include_subkeys=True)

    other = rnp.Rnp()
    result = other.import_keys(rnp.Input.from_bytes(public))
    assert [k["public"] for k in result["keys"]] == ["new", "new"]
    imported = other.find_key_by_fingerprint(fingerprint)
    assert imported.alg() == "ML-DSA-65+ED25519"
    assert imported.has_public_key()
    assert not imported.has_secret_key()
    assert [k.fingerprint() for k in imported.subkeys()] == [subkey_fingerprint]

    result = other.import_keys(rnp.Input.from_bytes(secret))
    assert [k["secret"] for k in result["keys"]] == ["new", "new"]
    imported = other.find_key_by_fingerprint(fingerprint)
    assert imported.has_secret_key()
    assert_key_structure(imported, "ML-DSA-65+ED25519", "ML-KEM-768+X25519", 6)

    # the imported secret key signs and decrypts
    message = other.sign(imported, rnp.Input.from_bytes(PLAINTEXT))
    verify_message(other, message, "ML-DSA-65+ED25519")
    encrypted = other.encrypt(rnp.Input.from_bytes(PLAINTEXT), imported)
    assert other.decrypt(rnp.Input.from_bytes(encrypted)) == PLAINTEXT

    # and the original keyring verifies what the imported key made
    verify_message(rpgp, message, "ML-DSA-65+ED25519")


@requires_v6
@requires_mldsa65_kem768
def test_pqc_v6_key_export_armored():
    rpgp = rnp.Rnp()
    key = generate_v6_key(rpgp, "ML-DSA-65+ED25519", "ML-KEM-768+X25519")

    public = key.export_public(include_subkeys=True).decode("ascii")
    assert public.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n")
    secret = key.export_secret(include_subkeys=True).decode("ascii")
    assert secret.startswith("-----BEGIN PGP PRIVATE KEY BLOCK-----\r\n")
    # RFC 9580, section 6.1: no CRC24 footer for version 6 keys
    for armored in (public, secret):
        for line in armored.splitlines():
            assert not (line.startswith("=") and len(line) == 5)


@requires_v6
@requires_mldsa65_kem768
def test_pqc_v6_key_export_armored_import():
    """Import the armored export of a version 6 key into another keyring."""
    rpgp = rnp.Rnp()
    key = generate_v6_key(rpgp, "ML-DSA-65+ED25519", "ML-KEM-768+X25519")
    fingerprint = key.fingerprint()

    public = key.export_public(include_subkeys=True)
    assert public.endswith(b"-----END PGP PUBLIC KEY BLOCK-----\r\n")
    other = rnp.Rnp()
    other.import_keys(rnp.Input.from_bytes(public))
    imported = other.find_key_by_fingerprint(fingerprint)
    assert imported.has_public_key()
    assert imported.alg() == "ML-DSA-65+ED25519"
    assert [k.alg() for k in imported.subkeys()] == ["ML-KEM-768+X25519"]


@requires_mldsa65_kem768
def test_pqc_v6_sample_key():
    """Import the version 6 ML-DSA-65 + Ed25519 sample key of draft-ietf-openpgp-pqc."""
    primary_fingerprint = (
        "a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f"
    )
    subkey_fingerprint = (
        "7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4"
    )

    rpgp = rnp.Rnp()
    result = rpgp.import_keys(
        rnp.Input.from_path(PQC_DATA + "v6-mldsa-65-sample-pk.asc")
    )
    assert [k["public"] for k in result["keys"]] == ["new", "new"]
    assert [k["secret"] for k in result["keys"]] == ["none", "none"]

    primary = rpgp.find_key_by_fingerprint(primary_fingerprint)
    assert primary.alg() == "ML-DSA-65+ED25519"
    assert primary.is_primary()
    assert list(primary.userids()) == ["PQC user (Test Key) <pqc-test-key@example.com>"]
    assert not primary.has_secret_key()
    subkey = rpgp.find_key_by_fingerprint(subkey_fingerprint)
    assert subkey.alg() == "ML-KEM-768+X25519"
    assert subkey.is_sub()
    assert subkey.primary_fingerprint().lower() == primary_fingerprint

    pkts = public_key_packets(primary)
    assert packet_of(pkts, "Public Key")["version"] == 6
    assert packet_of(pkts, "Public Key")["algorithm"] == 30
    assert packet_of(pkts, "Public Subkey")["version"] == 6
    assert packet_of(pkts, "Public Subkey")["algorithm"] == 35
    for pkt in pkts:
        if pkt["header"]["tag.str"] == "Signature":
            assert pkt["version"] == 6
            assert pkt["algorithm"] == 30

    # the sample detached signature of the text "Testing\n"
    signature = rnp.parse(
        rnp.Input.from_path(PQC_DATA + "v6-mldsa-65-sample-signature.asc")
    )
    assert signature[0]["version"] == 6
    assert signature[0]["algorithm"] == 30
    rpgp.verify_detached(
        rnp.Input.from_bytes(b"Testing\n"),
        rnp.Input.from_path(PQC_DATA + "v6-mldsa-65-sample-signature.asc"),
    )

    result = rpgp.import_keys(
        rnp.Input.from_path(PQC_DATA + "v6-mldsa-65-sample-sk.asc")
    )
    assert [k["secret"] for k in result["keys"]] == ["new", "new"]
    primary = rpgp.find_key_by_fingerprint(primary_fingerprint)
    assert primary.has_secret_key()

    # the sample message is encrypted to the ML-KEM-768+X25519 subkey with a
    # version 6 PKESK
    message = rnp.parse(
        rnp.Input.from_path(PQC_DATA + "v6-mldsa-65-sample-message.asc")
    )
    assert message[0]["version"] == 6
    assert message[0]["algorithm"] == 35
    decrypted = rpgp.decrypt(
        rnp.Input.from_path(PQC_DATA + "v6-mldsa-65-sample-message.asc")
    )
    assert decrypted == b"Testing\n"

    assert_sign_verify(rpgp, primary, "ML-DSA-65+ED25519")
    assert_encrypt_decrypt(rpgp, primary, 35)


@requires_v6
@requires_mldsa65_kem768
def test_pqc_prefer_pqc_subkey():
    """A version 4 key with a classical and a post-quantum encryption subkey."""
    rpgp = rnp.Rnp()
    key = rpgp.generate_eddsa_25519("mixed", None)
    op = rnp.Generate.start_subkey(rpgp, key, "ML-KEM-768+X25519")
    op.finish()
    key = rpgp.find_key_by_fingerprint(key.fingerprint())
    assert sorted(s.alg() for s in key.subkeys()) == ["ECDH", "ML-KEM-768+X25519"]

    # ECDH is 18, ML-KEM-768+X25519 is 35
    for prefer, algorithm in ((False, 18), (True, 35)):
        outp = rnp.Output.to_bytes()
        op = rnp.Encrypt.start(rpgp, rnp.Input.from_bytes(PLAINTEXT), outp)
        assert not op.prefer_pqc
        if prefer:
            op.prefer_pqc = True
            assert op.prefer_pqc
        op.add_recipient(key)
        op.finish()
        encrypted = outp.bytes()
        pkesk = packet_of(rnp.parse(rnp.Input.from_bytes(encrypted)), PKESK)
        assert pkesk["algorithm"] == algorithm
        assert rpgp.decrypt(rnp.Input.from_bytes(encrypted)) == PLAINTEXT


@requires_v6
def test_pqc_skesk_v6_symmetric_encrypt():
    """Password-based encryption with a version 6 SKESK packet."""
    rpgp = rnp.Rnp()
    outp = rnp.Output.to_bytes()
    op = rnp.Encrypt.start(rpgp, rnp.Input.from_bytes(PLAINTEXT), outp)
    op.add_password("password")
    op.aead = "OCB"
    assert not op.skesk_v6
    op.skesk_v6 = True
    assert op.skesk_v6
    op.finish()
    encrypted = outp.bytes()
    skesk = packet_of(rnp.parse(rnp.Input.from_bytes(encrypted)), SKESK)
    assert skesk["version"] == 6
    rpgp.set_password_provider(lambda key, reason: "password")
    assert rpgp.decrypt(rnp.Input.from_bytes(encrypted)) == PLAINTEXT
