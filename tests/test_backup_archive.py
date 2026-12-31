"""Signed and encrypted backup archives of librnp 0.19.0."""

import pytest
from helpers import allow_legacy_encryption

import rnp
from rnp.lib import _lib

requires_backup_archive = pytest.mark.skipif(
    not _lib.features.get("have-rnp-backup-archive-create"),
    reason="needs librnp 0.19.0 or newer",
)


def generate(rpgp, userid, usage):
    op = rnp.Generate.start(rpgp, "RSA")
    op.bits = 2048
    op.uid = userid
    op.usage = usage
    return op.finish()


@requires_backup_archive
def test_backup_archive_roundtrip():
    rpgp = rnp.Rnp()
    allow_legacy_encryption(rpgp)
    backup_key = generate(rpgp, "backed-up <bu@example.com>", "sign")
    signing_key = generate(rpgp, "signer <signer@example.com>", "sign")
    encryption_key = generate(rpgp, "encryptor <enc@example.com>", "encrypt")

    archive = rpgp.backup_archive_create([backup_key], signing_key, encryption_key)
    assert isinstance(archive, bytes)

    # The keys of the envelope must be available in the FFI that loads the
    # archive: the secret encryption key and the public signing key.
    other = rnp.Rnp()
    allow_legacy_encryption(other)
    other.import_keys(rnp.Input.from_bytes(encryption_key.export_secret(armored=False)))
    other.import_keys(rnp.Input.from_bytes(signing_key.export_public(armored=False)))
    decryption_key = other.find_key_by_userid("encryptor <enc@example.com>")
    signing_public = other.find_key_by_userid("signer <signer@example.com>")

    other.backup_archive_load(
        rnp.Input.from_bytes(archive), decryption_key, signing_public
    )
    recovered = other.find_key_by_userid("backed-up <bu@example.com>")
    assert recovered is not None
    assert recovered.has_secret_key()
    assert recovered.fingerprint() == backup_key.fingerprint()

    # the recovered key signs, and the signature verifies with its public part
    message = other.sign(recovered, rnp.Input.from_bytes(b"backup data"))
    verify = other.verify(rnp.Input.from_bytes(message))
    assert next(verify.signatures()).status() == 0


@requires_backup_archive
def test_backup_archive_explicit_parameters():
    rpgp = rnp.Rnp()
    allow_legacy_encryption(rpgp)
    backup_key = generate(rpgp, "backed-up <bu@example.com>", "sign")
    signing_key = generate(rpgp, "signer <signer@example.com>", "sign")
    encryption_key = generate(rpgp, "encryptor <enc@example.com>", "encrypt")

    archive = rpgp.backup_archive_create(
        [backup_key],
        signing_key,
        encryption_key,
        hashalg="SHA512",
        cipher="AES256",
        aead="OCB",
    )
    other = rnp.Rnp()
    allow_legacy_encryption(other)
    other.import_keys(rnp.Input.from_bytes(encryption_key.export_secret(armored=False)))
    other.import_keys(rnp.Input.from_bytes(signing_key.export_public(armored=False)))
    other.backup_archive_load(
        rnp.Input.from_bytes(archive),
        other.find_key_by_userid("encryptor <enc@example.com>"),
        other.find_key_by_userid("signer <signer@example.com>"),
    )
    recovered = other.find_key_by_userid("backed-up <bu@example.com>")
    assert recovered.has_secret_key()


@requires_backup_archive
def test_backup_archive_wrong_signing_key():
    rpgp = rnp.Rnp()
    allow_legacy_encryption(rpgp)
    backup_key = generate(rpgp, "backed-up <bu@example.com>", "sign")
    signing_key = generate(rpgp, "signer <signer@example.com>", "sign")
    encryption_key = generate(rpgp, "encryptor <enc@example.com>", "encrypt")
    other_signer = generate(rpgp, "other <other@example.com>", "sign")

    archive = rpgp.backup_archive_create([backup_key], signing_key, encryption_key)

    other = rnp.Rnp()
    allow_legacy_encryption(other)
    other.import_keys(rnp.Input.from_bytes(encryption_key.export_secret(armored=False)))
    other.import_keys(rnp.Input.from_bytes(other_signer.export_public(armored=False)))
    with pytest.raises(rnp.RnpException):
        other.backup_archive_load(
            rnp.Input.from_bytes(archive),
            other.find_key_by_userid("encryptor <enc@example.com>"),
            other.find_key_by_userid("other <other@example.com>"),
        )
    assert other.find_key_by_userid("backed-up <bu@example.com>") is None


@requires_backup_archive
def test_backup_archive_output_to_file(tmp_path):
    rpgp = rnp.Rnp()
    allow_legacy_encryption(rpgp)
    backup_key = generate(rpgp, "backed-up <bu@example.com>", "sign")
    signing_key = generate(rpgp, "signer <signer@example.com>", "sign")
    encryption_key = generate(rpgp, "encryptor <enc@example.com>", "encrypt")

    path = tmp_path / "backup.pgp"
    assert (
        rpgp.backup_archive_create(
            [backup_key],
            signing_key,
            encryption_key,
            outp=rnp.Output.to_path(str(path)),
        )
        is None
    )
    # the archive is a binary OpenPGP message by default
    archive = path.read_bytes()
    assert archive
    assert not archive.startswith(b"-----BEGIN PGP MESSAGE-----")
