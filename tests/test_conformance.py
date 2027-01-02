"""Run the versioned cross-binding OpenPGP conformance corpus.

Loads ``conformance/v1/manifest.json`` relative to the repository root and
executes every case whose operation and required capability tags are
supported by this binding and the loaded librnp. Cases that require an
unsupported feature are skipped with the case ID and reason.
"""

import json
import time
from pathlib import Path

import pytest

import rnp

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "conformance" / "v1"
MANIFEST_PATH = CORPUS_DIR / "manifest.json"

_FINGERPRINT_KEYS = ("fingerprint", "signer_fingerprint")


def _load_manifest():
    with MANIFEST_PATH.open(encoding="utf-8") as manifest_file:
        return json.load(manifest_file)


MANIFEST = _load_manifest()
CASES = MANIFEST["cases"]


def _supports(feature_type, name):
    if not hasattr(rnp, "supports"):
        return False
    try:
        return bool(rnp.supports(feature_type, name))
    except rnp.RnpException:
        return False


def _probe_security_rules():
    for method in ("add_security_rule", "get_security_rule"):
        if not hasattr(rnp.Rnp, method):
            return False
    for constant in ("RNP_SECURITY_DEFAULT", "RNP_SECURITY_OVERRIDE"):
        if not hasattr(rnp, constant):
            return False
    try:
        lib = rnp.Rnp()
        lib.add_security_rule(
            "hash algorithm",
            "SHA1",
            rnp.RNP_SECURITY_DEFAULT,
            from_time=0,
            flags=rnp.RNP_SECURITY_OVERRIDE,
        )
        rule = lib.get_security_rule("hash algorithm", "SHA1", int(time.time()))
    except rnp.RnpException:
        return False
    return rule.get("level") == rnp.RNP_SECURITY_DEFAULT


def _detect_capabilities():
    aead_api = (
        hasattr(rnp.Rnp, "encrypt") and getattr(rnp.Encrypt, "aead", None) is not None
    )
    return {
        "crypto-refresh": _supports("public key algorithm", "ED448")
        and _supports("public key algorithm", "X448"),
        "pqc": _supports("public key algorithm", "ML-DSA-65+ED25519")
        and _supports("public key algorithm", "ML-KEM-768+X25519"),
        "aead": aead_api
        and any(_supports("aead algorithm", name) for name in ("EAX", "OCB", "GCM")),
        "security-rules": _probe_security_rules(),
    }


CAPABILITIES = _detect_capabilities()


def _corpus_bytes(relpath):
    return (CORPUS_DIR / relpath).read_bytes()


def _load_primary_key(lib, relpath):
    lib.load_keys(rnp.Input.from_bytes(_corpus_bytes(relpath)), "GPG")
    for fingerprint in list(lib.fingerprints()):
        key = lib.find_key_by_fingerprint(fingerprint)
        if key is not None and key.is_primary():
            return key
    return None


def _signature_fingerprint(sig):
    fingerprint = sig.key_fingerprint()
    if not fingerprint:
        signer = sig.key()
        if signer is not None:
            fingerprint = signer.fingerprint()
    return fingerprint


def _verify_detached(lib, data, signature):
    """Verify a detached signature; return (valid, signer fingerprints, error)."""
    try:
        op = lib.verify_detached(
            rnp.Input.from_bytes(data), rnp.Input.from_bytes(signature)
        )
    except rnp.RnpException as exc:
        return False, [], str(exc)
    fingerprints = []
    seen = False
    all_valid = True
    for sig in op.signatures():
        seen = True
        if sig.status() != 0:
            all_valid = False
            continue
        fingerprint = _signature_fingerprint(sig)
        if fingerprint:
            fingerprints.append(fingerprint)
    return seen and all_valid, fingerprints, None


def _verify_result(valid, fingerprints, error):
    result = {"valid": valid}
    if fingerprints:
        result["signer_fingerprint"] = fingerprints[0]
    if error:
        result["error"] = error
    return result


def _run_parse_certificate(case):
    lib = rnp.Rnp()
    if case.get("expect_error"):
        try:
            key = _load_primary_key(lib, case["certificate"])
        except rnp.RnpException:
            return None
        message = f"{case['id']}: expected {case['certificate']} to be rejected"
        assert key is None, message
        return None
    key = _load_primary_key(lib, case["certificate"])
    assert key is not None, f"{case['id']}: no primary key loaded"
    return {
        "fingerprint": key.fingerprint(),
        "version": key.version(),
        "algorithm": key.alg(),
        "userid": key.primary_userid(),
        "subkey_algorithms": [subkey.alg() for subkey in key.subkeys()],
    }


def _run_verify_detached(case):
    lib = rnp.Rnp()
    cert = _load_primary_key(lib, case["certificate"])
    assert cert is not None, f"{case['id']}: no primary key loaded"
    valid, fingerprints, error = _verify_detached(
        lib, _corpus_bytes(case["data"]), _corpus_bytes(case["signature"])
    )
    return _verify_result(valid, fingerprints, error)


def _run_sign_detached_roundtrip(case):
    lib = rnp.Rnp()
    primary = _load_primary_key(lib, case["secret_key"])
    assert primary is not None, f"{case['id']}: no primary key loaded"
    signer = None
    expected = case.get("expect", {}).get("signer_fingerprint")
    if expected:
        candidate = lib.find_key_by_fingerprint(expected.upper())
        if candidate is not None and candidate.can_sign():
            signer = candidate
    if signer is None:
        signer = primary if primary.can_sign() else primary.to("sign")
    assert signer is not None, f"{case['id']}: no signing key available"
    if signer.is_locked():
        signer.unlock()
    data = _corpus_bytes(case["data"])
    signature = lib.sign_detached(signer, rnp.Input.from_bytes(data))
    assert signature, f"{case['id']}: signing produced no signature"

    verifier = rnp.Rnp()
    cert = _load_primary_key(verifier, case["certificate"])
    assert cert is not None, f"{case['id']}: no primary key loaded"
    valid, fingerprints, error = _verify_detached(verifier, data, signature)
    assert valid, f"{case['id']}: round-trip signature did not verify: {error}"
    return _verify_result(valid, fingerprints, error)


def _run_encrypt_decrypt_roundtrip(case):
    data = _corpus_bytes(case["data"])
    encrypt_lib = rnp.Rnp()
    cert = _load_primary_key(encrypt_lib, case["certificate"])
    assert cert is not None, f"{case['id']}: no primary key loaded"
    recipient = cert.to("encrypt")
    if recipient is None:
        recipient = cert.to("encrypt", subkeys_only=True)
    if recipient is None and cert.can_encrypt():
        recipient = cert
    assert recipient is not None, f"{case['id']}: no encryption key available"
    ciphertext = encrypt_lib.encrypt(rnp.Input.from_bytes(data), recipient)
    assert ciphertext, f"{case['id']}: encryption produced no output"

    decrypt_lib = rnp.Rnp()
    secret = _load_primary_key(decrypt_lib, case["secret_key"])
    assert secret is not None, f"{case['id']}: no primary key loaded"
    plaintext = decrypt_lib.decrypt(rnp.Input.from_bytes(ciphertext))
    return {"plaintext": plaintext}


def _run_decrypt(case):
    lib = rnp.Rnp()
    secret = _load_primary_key(lib, case["secret_key"])
    assert secret is not None, f"{case['id']}: no primary key loaded"
    ciphertext = _corpus_bytes(case["ciphertext"])
    if case.get("expect_error"):
        try:
            lib.decrypt(rnp.Input.from_bytes(ciphertext))
        except rnp.RnpException:
            return None
        pytest.fail(f"{case['id']}: expected decryption to fail")
    return {"plaintext": lib.decrypt(rnp.Input.from_bytes(ciphertext))}


def _run_verify_receipt(case):
    lib = rnp.Rnp()
    cert = _load_primary_key(lib, case["certificate"])
    assert cert is not None, f"{case['id']}: no primary key loaded"
    receipt = _corpus_bytes(case["receipt"])
    valid, fingerprints, error = _verify_detached(
        lib, receipt, _corpus_bytes(case["signature"])
    )
    result = _verify_result(valid, fingerprints, error)
    result["receipt"] = receipt
    return result


def _run_policy_override(case):
    if not hasattr(rnp.Rnp, "add_security_rule"):
        pytest.skip(f"{case['id']}: add_security_rule is not exposed")
    levels = {
        "default": getattr(rnp, "RNP_SECURITY_DEFAULT", None),
        "insecure": getattr(rnp, "RNP_SECURITY_INSECURE", None),
        "prohibited": getattr(rnp, "RNP_SECURITY_PROHIBITED", None),
    }
    override_flag = getattr(rnp, "RNP_SECURITY_OVERRIDE", None)
    rule = case["rule"]
    if rule["level"] not in levels:
        pytest.fail(f"{case['id']}: unknown security level {rule['level']!r}")
    level = levels[rule["level"]]
    if level is None or (rule.get("override") and override_flag is None):
        pytest.skip(f"{case['id']}: security rule API is not supported")
    flags = override_flag if rule.get("override") else 0
    lib = rnp.Rnp()
    try:
        lib.add_security_rule(
            rule["type"],
            rule["name"],
            level,
            from_time=rule.get("from_time", 0),
            flags=flags,
        )
    except rnp.RnpException as exc:
        pytest.skip(f"{case['id']}: librnp rejected the security rule: {exc}")
    cert = _load_primary_key(lib, case["certificate"])
    assert cert is not None, f"{case['id']}: no primary key loaded"
    valid, fingerprints, error = _verify_detached(
        lib, _corpus_bytes(case["data"]), _corpus_bytes(case["signature"])
    )
    return _verify_result(valid, fingerprints, error)


OPERATIONS = {
    "parse_certificate": _run_parse_certificate,
    "verify_detached": _run_verify_detached,
    "sign_detached_roundtrip": _run_sign_detached_roundtrip,
    "encrypt_decrypt_roundtrip": _run_encrypt_decrypt_roundtrip,
    "decrypt": _run_decrypt,
    "verify_receipt": _run_verify_receipt,
    "policy_override": _run_policy_override,
}

OPERATION_API = {
    "parse_certificate": ("load_keys", "fingerprints", "find_key_by_fingerprint"),
    "verify_detached": ("load_keys", "verify_detached"),
    "sign_detached_roundtrip": ("load_keys", "sign_detached", "verify_detached"),
    "encrypt_decrypt_roundtrip": ("load_keys", "encrypt", "decrypt"),
    "decrypt": ("load_keys", "decrypt"),
    "verify_receipt": ("load_keys", "verify_detached"),
    "policy_override": ("load_keys", "verify_detached", "add_security_rule"),
}


def _assert_expect(case, actual):
    expect = case["expect"]
    for field, expected in expect.items():
        if field == "contains":
            receipt = actual["receipt"]
            for needle in expected:
                message = f"{case['id']}: receipt does not contain {needle!r}"
                assert needle.encode("utf-8") in receipt, message
            continue
        if field == "plaintext":
            expected = _corpus_bytes(expected)
        assert field in actual, f"{case['id']}: no result for {field!r}"
        observed = actual[field]
        if field in _FINGERPRINT_KEYS:
            message = f"{case['id']}: missing {field}, expected {expected!r}"
            assert observed is not None, message
            message = f"{case['id']}: {field}: expected {expected!r}, got {observed!r}"
            assert observed.upper() == expected.upper(), message
            continue
        detail = f" (error: {actual['error']})" if actual.get("error") else ""
        assert observed == expected, (
            f"{case['id']}: {field}: expected {expected!r}, "
            f"got {observed!r}{detail}"
        )


def test_manifest_version():
    assert MANIFEST.get("version") == 1


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_conformance_case(case):
    version = MANIFEST.get("version")
    assert version == 1, f"unsupported corpus version {version}"
    handler = OPERATIONS.get(case["operation"])
    if handler is None:
        pytest.skip(f"{case['id']}: unsupported operation {case['operation']}")
    missing_api = [
        method
        for method in OPERATION_API.get(case["operation"], ())
        if not hasattr(rnp.Rnp, method)
    ]
    if missing_api:
        pytest.skip(f"{case['id']}: binding lacks API: {', '.join(missing_api)}")
    missing = [
        capability
        for capability in case.get("capabilities", [])
        if not CAPABILITIES.get(capability, False)
    ]
    if missing:
        pytest.skip(f"{case['id']}: unsupported capabilities: {', '.join(missing)}")
    actual = handler(case)
    if "expect" in case:
        _assert_expect(case, actual)
