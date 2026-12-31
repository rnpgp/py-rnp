#!/usr/bin/env python

import json
from collections.abc import Iterable
from ctypes import (
    CFUNCTYPE,
    POINTER,
    addressof,
    byref,
    c_bool,
    c_char,
    c_char_p,
    c_size_t,
    c_uint32,
    c_uint64,
    c_void_p,
    cast,
    pointer,
    py_object,
)

from .key import Key
from .lib import (
    KEY_PROVIDER,
    PASS_PROVIDER,
    RNP_LOAD_SAVE_PERMISSIVE,
    RNP_LOAD_SAVE_PUBLIC_KEYS,
    RNP_LOAD_SAVE_SECRET_KEYS,
    RNP_LOAD_SAVE_SINGLE,
    BackupArchiveParams,
    EntropyEncodingParams,
    RnpException,
    _encode,
    _flags,
    _inp,
    _lib,
    _obj,
)
from .op.encrypt import Encrypt
from .op.sign import Sign
from .op.verify import Verify
from .output import Output

_SECURITY_RULE_TYPES = {
    "hash": "hash algorithm",
    "symmetric": "symmetric algorithm",
    "public-key": "public key algorithm",
}


class Rnp:
    def __init__(self, pub_format="GPG", sec_format="GPG"):
        self._obj = c_void_p()
        _lib.rnp_ffi_create(
            byref(self._obj), pub_format.encode("ascii"), sec_format.encode("ascii")
        )

    def __del__(self):
        _lib.rnp_ffi_destroy(self._obj)

    def obj(self):
        return self._obj

    def load_keys(self, inp, fmt, public_keys=True, secret_keys=True):
        inp = _inp(inp)
        flags = Rnp._load_save_flags(public_keys, secret_keys)
        _lib.rnp_load_keys(self._obj, fmt.encode("ascii"), inp.obj(), flags)

    def unload_keys(self, public_keys=True, secret_keys=True):
        flags = Rnp._load_save_flags(public_keys, secret_keys)
        _lib.rnp_unload_keys(self._obj, flags)

    def save_keys(self, outp, fmt, public_keys=True, secret_keys=True):
        flags = Rnp._load_save_flags(public_keys, secret_keys)
        _lib.rnp_save_keys(self._obj, fmt.encode("ascii"), outp.obj(), flags)

    def import_keys(
        self, inp, public_keys=True, secret_keys=True, permissive=True, single=False
    ):
        inp = _inp(inp)
        try:
            jsn = None
            pjsn = pointer(c_char_p())
            flags = Rnp._import_key_flags(public_keys, secret_keys, permissive, single)
            _lib.rnp_import_keys(self._obj, inp.obj(), flags, pjsn)
            jsn = pjsn.contents
            return json.loads(jsn.value.decode("utf-8"))
        finally:
            _lib.rnp_buffer_destroy(jsn)

    def import_signatures(self, inp):
        inp = _inp(inp)
        try:
            jsn = None
            pjsn = pointer(c_char_p())
            _lib.rnp_import_signatures(self._obj, inp.obj(), 0, pjsn)
            jsn = pjsn.contents
            return json.loads(jsn.value.decode("utf-8"))
        finally:
            _lib.rnp_buffer_destroy(jsn)

    def public_key_count(self):
        count = c_size_t()
        _lib.rnp_get_public_key_count(self._obj, byref(count))
        return count.value

    def secret_key_count(self):
        count = c_size_t()
        _lib.rnp_get_secret_key_count(self._obj, byref(count))
        return count.value

    def _find_key(self, identifier_type, identifier):
        handle = c_void_p()
        _lib.rnp_locate_key(self._obj, identifier_type, identifier, byref(handle))
        if handle.value:
            return Key(handle)

    def find_key_by_id(self, keyid):
        return self._find_key("keyid".encode("ascii"), keyid.encode("ascii"))

    def find_key_by_userid(self, userid):
        return self._find_key("userid".encode("ascii"), userid.encode("utf-8"))

    def find_key_by_fingerprint(self, fpr):
        return self._find_key("fingerprint".encode("ascii"), fpr.encode("ascii"))

    def userids(self):
        return self._identifiers("userid")

    def keyids(self):
        return self._identifiers("keyid")

    def fingerprints(self):
        return self._identifiers("fingerprint")

    def grips(self):
        return self._identifiers("grip")

    def _identifiers(self, typ):
        it = c_void_p()
        try:
            _lib.rnp_identifier_iterator_create(
                self._obj, byref(it), typ.encode("ascii")
            )
            while True:
                identifier = c_char_p()
                _lib.rnp_identifier_iterator_next(it, byref(identifier))
                if identifier.value:
                    # pylint: disable=E1101
                    yield identifier.value.decode("utf-8")
                else:
                    break
        finally:
            _lib.rnp_identifier_iterator_destroy(it)

    def generate_key(self, description):
        try:
            presults = c_char_p()
            jsn = json.dumps(description)
            _lib.rnp_generate_key_json(self._obj, jsn.encode("utf-8"), byref(presults))
            # pylint: disable=E1101
            results = json.loads(presults.value.decode("utf-8"))
            for entry in results:
                results[entry] = self._find_key(
                    next(iter(results[entry].keys())).encode("ascii"),
                    next(iter(results[entry].values())).encode("ascii"),
                )
            return results
        finally:
            _lib.rnp_buffer_destroy(presults)

    def generate_rsa(self, userid, password, bits, subbits=0):
        pkey = c_void_p()
        _lib.rnp_generate_key_rsa(
            self._obj,
            bits,
            subbits,
            userid.encode("utf-8"),
            _encode(password),
            byref(pkey),
        )
        if pkey.value:
            return Key(pkey)

    def generate_dsa_elgamal(self, userid, password, bits, subbits=0):
        pkey = c_void_p()
        _lib.rnp_generate_key_dsa_eg(
            self._obj,
            bits,
            subbits,
            userid.encode("utf-8"),
            _encode(password),
            byref(pkey),
        )
        if pkey.value:
            return Key(pkey)

    def generate_ecdsa_ecdh(self, userid, password, curve):
        pkey = c_void_p()
        _lib.rnp_generate_key_ec(
            self._obj,
            curve.encode("ascii"),
            userid.encode("utf-8"),
            _encode(password),
            byref(pkey),
        )
        if pkey.value:
            return Key(pkey)

    def generate_eddsa_25519(self, userid, password):
        pkey = c_void_p()
        _lib.rnp_generate_key_25519(
            self._obj, userid.encode("utf-8"), _encode(password), byref(pkey)
        )
        if pkey.value:
            return Key(pkey)

    def generate_sm2(self, userid, password):
        pkey = c_void_p()
        _lib.rnp_generate_key_sm2(
            self._obj, userid.encode("utf-8"), _encode(password), byref(pkey)
        )
        if pkey.value:
            return Key(pkey)

    def generate(
        self, userid, password, typ, bits, curve, subtyp=None, subbits=0, subcurve=None
    ):
        pkey = c_void_p()
        _lib.rnp_generate_key_ex(
            self._obj,
            typ.encode("ascii"),
            _encode(subtyp),
            bits,
            subbits,
            _encode(curve),
            _encode(subcurve),
            userid.encode("utf-8"),
            _encode(password),
            byref(pkey),
        )
        if pkey.value:
            return Key(pkey)

    def export_autocrypt(self, userid, primary, subkey=None, outp=None):
        with Output.default(outp) as outp:
            _lib.rnp_key_export_autocrypt(
                primary.obj(), _obj(subkey), _encode(userid), outp.obj(), 0
            )
            return outp.default_output()

    def sign(
        self,
        signers,
        inp,
        armored=None,
        hashalg=None,
        compression=None,
        creation_time=None,
        lifetime=None,
        outp=None,
    ):
        with Output.default(outp) as outp:
            op = Sign.start(self, inp, outp)
            self._do_sign(
                op, signers, armored, hashalg, compression, creation_time, lifetime
            )
            return outp.default_output()

    def sign_cleartext(
        self,
        signers,
        inp,
        hashalg=None,
        compression=None,
        creation_time=None,
        lifetime=None,
        outp=None,
    ):
        with Output.default(outp) as outp:
            op = Sign.start_cleartext(self, inp, outp)
            self._do_sign(
                op, signers, None, hashalg, compression, creation_time, lifetime
            )
            return outp.default_output()

    def sign_detached(
        self,
        signers,
        inp,
        armored=None,
        hashalg=None,
        compression=None,
        creation_time=None,
        lifetime=None,
        outp=None,
    ):
        with Output.default(outp) as outp:
            op = Sign.start_detached(self, inp, outp)
            self._do_sign(
                op, signers, armored, hashalg, compression, creation_time, lifetime
            )
            return outp.default_output()

    def verify(self, inp, outp=None):
        op = Verify.start(self, inp, outp)
        op.finish()
        return op

    def verify_detached(self, inpdata, inpsig):
        op = Verify.start_detached(self, inpdata, inpsig)
        op.finish()
        return op

    def encrypt(
        self,
        inp,
        recipients,
        armored=None,
        compression=None,
        cipher=None,
        aead=None,
        aead_bits=None,
        outp=None,
    ):
        with Output.default(outp) as outp:
            op = Encrypt.start(self, inp, outp)
            self._do_encrypt(
                op,
                recipients,
                armored=armored,
                compression=compression,
                cipher=cipher,
                aead=aead,
                aead_bits=aead_bits,
            )
            return outp.default_output()

    def encrypt_and_sign(
        self,
        inp,
        recipients,
        signers,
        armored=None,
        compression=None,
        cipher=None,
        aead=None,
        aead_bits=None,
        hashalg=None,
        creation_time=None,
        lifetime=None,
        outp=None,
    ):
        with Output.default(outp) as outp:
            op = Encrypt.start(self, inp, outp)
            if hashalg is not None:
                op.hashalg = hashalg
            if creation_time is not None:
                op.creation_time = creation_time
            if lifetime is not None:
                op.lifetime = lifetime

            signers = [] if signers is None else signers
            signers = [signers] if isinstance(signers, Key) else signers
            for signer in signers:
                op.add_signature(signer)

            self._do_encrypt(
                op,
                recipients=recipients,
                armored=armored,
                compression=compression,
                cipher=cipher,
                aead=aead,
                aead_bits=aead_bits,
            )
            return outp.default_output()

    def symmetric_encrypt(
        self,
        inp,
        passwords,
        armored=None,
        compression=None,
        cipher=None,
        aead=None,
        aead_bits=None,
        s2k_hashalg=None,
        s2k_iterations=None,
        s2k_cipher=None,
        outp=None,
    ):
        with Output.default(outp) as outp:
            op = Encrypt.start(self, inp, outp)
            passwords = [] if passwords is None else passwords
            passwords = (
                [passwords]
                if isinstance(passwords, (str, bytes, bytearray))
                else passwords
            )
            for password in passwords:
                op.add_password(password, s2k_hashalg, s2k_iterations, s2k_cipher)

            self._do_encrypt(
                op,
                recipients=None,
                armored=armored,
                compression=compression,
                cipher=cipher,
                aead=aead,
                aead_bits=aead_bits,
            )
            return outp.default_output()

    @staticmethod
    def _do_encrypt(op, recipients, armored, compression, cipher, aead, aead_bits):
        if armored is not None:
            op.armored = armored
        if compression is not None:
            op.compression = compression
        if cipher is not None:
            op.cipher = cipher
        if aead is not None:
            op.aead = aead
        if aead_bits is not None:
            op.aead_bits = aead_bits
        recipients = [] if recipients is None else recipients
        recipients = [recipients] if isinstance(recipients, Key) else recipients
        for recipient in recipients:
            op.add_recipient(recipient)

        op.finish()

    @staticmethod
    def _do_sign(op, signers, armored, hashalg, compression, creation_time, lifetime):
        signers = (signers,) if not isinstance(signers, Iterable) else signers
        for signer in signers:
            op.add_signer(signer)
        if armored is not None:
            op.armored = armored
        if hashalg is not None:
            op.hashalg = hashalg
        if compression is not None:
            op.compression = compression
        if creation_time is not None:
            op.creation_time = creation_time
        if lifetime is not None:
            op.lifetime = lifetime
        op.finish()

    def decrypt(self, inp, outp=None):
        inp = _inp(inp)
        with Output.default(outp) as outp:
            _lib.rnp_decrypt(self._obj, inp.obj(), outp.obj())
            return outp.default_output()

    def add_security_rule(self, feature_type, name, level, from_time=0, flags=0):
        """Add a security rule, overriding the default algorithm security
        settings. Rules should be added before keyrings are loaded (or keyrings
        should be reloaded afterwards), as key signature validation results are
        cached.

        Example: allow verification of data signatures made with SHA-1 after
        the default cutoff date (2019-01-19):

            rnp.add_security_rule(
                "hash algorithm",
                "SHA1",
                rnp.RNP_SECURITY_DEFAULT,
                from_time=0,
                flags=rnp.RNP_SECURITY_OVERRIDE,
            )

        and later remove it with (parameters must match the added rule exactly):

            rnp.remove_security_rule(
                "hash algorithm",
                "SHA1",
                level=rnp.RNP_SECURITY_DEFAULT,
                flags=rnp.RNP_SECURITY_OVERRIDE,
                from_time=0,
            )
        """
        _lib.rnp_add_security_rule(
            self._obj,
            feature_type.encode("utf-8"),
            name.encode("utf-8"),
            flags,
            from_time,
            level,
        )

    def get_security_rule(self, feature_type, name, check_time=0, usage=0):
        flags = c_uint32(usage)
        from_time = c_uint64()
        level = c_uint32()
        _lib.rnp_get_security_rule(
            self._obj,
            feature_type.encode("utf-8"),
            name.encode("utf-8"),
            check_time,
            byref(flags),
            byref(from_time),
            byref(level),
        )
        return {"flags": flags.value, "from": from_time.value, "level": level.value}

    def remove_security_rule(
        self, feature_type=None, name=None, level=0, flags=0, from_time=0
    ):
        removed = c_size_t()
        _lib.rnp_remove_security_rule(
            self._obj,
            _encode(feature_type),
            _encode(name),
            level,
            flags,
            from_time,
            byref(removed),
        )
        return removed.value

    def _check_security_rule_enumeration(self):
        if not _lib.features["have-security-rule-enumeration"]:
            raise RnpException(
                "security-rule enumeration requires librnp 0.19.0 or newer"
            )

    def security_rule_count(self):
        """Number of rules in the security profile, including default rules."""
        self._check_security_rule_enumeration()
        count = c_size_t()
        _lib.rnp_get_security_rule_count(self._obj, byref(count))
        return count.value

    def security_rule_at(self, index):
        """Return the rule at `index` in the security profile.

        The returned dict has the keys `type`, `name`, `level`, `from` and
        `flags`. `type` is the feature type of the rule: `hash algorithm`,
        `symmetric algorithm` or `public key algorithm` (the strings accepted
        by add_security_rule), or `s2k`, `integrity` or `aead` for the
        read-only rules that newer librnp releases enumerate.
        """
        self._check_security_rule_enumeration()
        try:
            ptype = pointer(c_char_p())
            pname = pointer(c_char_p())
            level = c_uint32()
            from_time = c_uint64()
            flags = c_uint32()
            _lib.rnp_get_security_rule_at(
                self._obj,
                index,
                ptype,
                pname,
                byref(level),
                byref(from_time),
                byref(flags),
            )
            rule_type = ptype.contents.value.decode("ascii")
            return {
                "type": _SECURITY_RULE_TYPES.get(rule_type, rule_type),
                "name": pname.contents.value.decode("utf-8"),
                "level": level.value,
                "from": from_time.value,
                "flags": flags.value,
            }
        finally:
            _lib.rnp_buffer_destroy(ptype.contents)
            _lib.rnp_buffer_destroy(pname.contents)

    def security_rules(self):
        """List all rules in the security profile, default rules included."""
        return [
            self.security_rule_at(index) for index in range(self.security_rule_count())
        ]

    def is_fips_mode_enabled(self):
        """Whether librnp was built with FIPS-compliant defaults
        (ENABLE_FIPS_MODE=On). Reflects the compile-time build switch only."""
        self._check_security_rule_enumeration()
        enabled = c_size_t()
        _lib.rnp_is_fips_mode_enabled(self._obj, byref(enabled))
        return bool(enabled.value)

    def set_timestamp(self, timestamp):
        """Override the timestamp used in all operations instead of the system
        time. Zero value restores the original behaviour."""
        _lib.rnp_set_timestamp(self._obj, timestamp)

    def request_password(self, key=None, context=None):
        """Request a password via the configured password provider."""
        password = c_char_p()
        try:
            _lib.rnp_request_password(
                self._obj, _obj(key), _encode(context), byref(password)
            )
            # pylint: disable=E1101
            return password.value.decode("utf-8")
        finally:
            if password.value:
                _lib.rnp_buffer_clear(password, len(password.value))
            _lib.rnp_buffer_destroy(password)

    def backup_archive_create(
        self,
        keys,
        signing_key,
        encryption_key,
        outp=None,
        hashalg=None,
        cipher=None,
        aead=None,
    ):
        """Create a signed and encrypted backup archive of secret keys.

        The archive is a standard OpenPGP message: the secret keys are
        concatenated, signed with signing_key and encrypted to
        encryption_key. It can be restored with backup_archive_load().

        Requires librnp 0.19.0 or newer."""
        if not _lib.features.get("have-rnp-backup-archive-create"):
            raise RnpException("Not supported in this version of librnp")
        keys = [keys] if isinstance(keys, Key) else list(keys)
        handles = (c_void_p * len(keys))(*(key.obj() for key in keys))
        params = None
        if hashalg is not None or cipher is not None or aead is not None:
            params = BackupArchiveParams(
                _encode(hashalg), _encode(cipher), _encode(aead)
            )
        with Output.default(outp) as outp:
            _lib.rnp_backup_archive_create(
                self._obj,
                handles,
                len(keys),
                signing_key.obj(),
                encryption_key.obj(),
                byref(params) if params is not None else None,
                outp.obj(),
            )
            return outp.default_output()

    def backup_archive_load(self, inp, decryption_key, signing_key_public):
        """Load a backup archive created by backup_archive_create().

        Decrypts the archive with decryption_key, verifies the signature
        against signing_key_public and imports the recovered secret keys
        into this keyring. Requires librnp 0.19.0 or newer."""
        if not _lib.features.get("have-rnp-backup-archive-load"):
            raise RnpException("Not supported in this version of librnp")
        inp = _inp(inp)
        _lib.rnp_backup_archive_load(
            self._obj, inp.obj(), decryption_key.obj(), signing_key_public.obj()
        )

    def entropy_encode_human_readable(
        self,
        alphabet=None,
        entropy_bits=0,
        group_size=0,
        disable_group_ids=False,
        disable_checksum=False,
        checksum_bits=0,
        checksum_id=None,
        separator=None,
    ):
        """Generate entropy and return it as (structured_form, flat_form).

        The flat form is suitable as a passphrase, the structured form is
        suitable for display to a human. Parameters of 0, False and None
        select the defaults of librnp. Requires librnp 0.19.0 or newer."""
        if not _lib.features.get("have-rnp-entropy-encode-human-readable"):
            raise RnpException("Not supported in this version of librnp")
        params = EntropyEncodingParams(
            _encode(alphabet),
            entropy_bits,
            group_size,
            disable_group_ids,
            disable_checksum,
            checksum_bits,
            checksum_id.encode("ascii") if checksum_id else b"\0",
            _encode(separator),
        )
        structured = c_char_p()
        flat = c_char_p()
        try:
            _lib.rnp_entropy_encode_human_readable(
                self._obj, byref(params), byref(structured), byref(flat)
            )
            # pylint: disable=E1101
            return (
                structured.value.decode("utf-8") if structured.value else None,
                flat.value.decode("utf-8") if flat.value else None,
            )
        finally:
            _lib.rnp_buffer_destroy(structured)
            _lib.rnp_buffer_destroy(flat)

    @staticmethod
    def _entropy_params(kwargs):
        return EntropyEncodingParams(
            _encode(kwargs.get("alphabet")),
            kwargs.get("entropy_bits", 0),
            kwargs.get("group_size", 0),
            kwargs.get("disable_group_ids", False),
            kwargs.get("disable_checksum", False),
            kwargs.get("checksum_bits", 0),
            kwargs.get("checksum_id", "").encode("ascii")[:1] or b"\0",
            _encode(kwargs.get("separator")),
        )

    def entropy_decode_human_readable(self, structured, **params):
        """Decode a structured human-readable entropy string.

        Validates the checksum and returns the flat passphrase form.
        Requires librnp 0.19.0 or newer."""
        if not _lib.features.get("have-rnp-entropy-decode-human-readable"):
            raise RnpException("Not supported in this version of librnp")
        encparams = Rnp._entropy_params(params)
        flat = c_char_p()
        try:
            _lib.rnp_entropy_decode_human_readable(
                _encode(structured), byref(encparams), byref(flat)
            )
            # pylint: disable=E1101
            return flat.value.decode("utf-8") if flat.value else None
        finally:
            _lib.rnp_buffer_destroy(flat)

    def entropy_encoding_validate(self, structured, **params):
        """Validate the checksum of a structured human-readable entropy string.

        Returns True when the encoding is valid, raises RnpException when
        the checksum does not match or the input is malformed. Requires
        librnp 0.19.0 or newer."""
        if not _lib.features.get("have-rnp-entropy-encoding-validate"):
            raise RnpException("Not supported in this version of librnp")
        encparams = Rnp._entropy_params(params)
        _lib.rnp_entropy_encoding_validate(_encode(structured), byref(encparams))
        return True

    def set_password_provider(self, provider):
        if provider is None:
            _lib.rnp_ffi_set_pass_provider(self._obj, cast(None, PASS_PROVIDER), None)
        else:
            self.pass_provider = py_object(provider)
            _lib.rnp_ffi_set_pass_provider(
                self._obj, Rnp.PASS_PROVIDER_PROXY, byref(self.pass_provider)
            )

    @staticmethod
    @CFUNCTYPE(
        c_bool, c_void_p, c_void_p, c_void_p, c_char_p, POINTER(c_char), c_size_t
    )
    def PASS_PROVIDER_PROXY(_rnp, app_ctx, pkey, reason, buf, buf_len):
        password = cast(app_ctx, POINTER(py_object)).contents.value
        if callable(password):
            key = Key(c_void_p(pkey), False)
            password = password(key, reason)

        if password is not None:
            if isinstance(password, str):
                password = password.encode("utf-8")

            if len(password) >= buf_len:
                return False

            buf = (c_char * buf_len).from_address(addressof(buf.contents))
            buf[: len(password)] = password[: len(password)]
            return True

        return False

    def set_key_provider(self, provider):
        if provider is None:
            _lib.rnp_ffi_set_key_provider(self._obj, cast(None, KEY_PROVIDER), None)
        else:
            self.key_provider = py_object([provider, self])
            _lib.rnp_ffi_set_key_provider(
                self._obj, Rnp.KEY_PROVIDER_PROXY, byref(self.key_provider)
            )

    @staticmethod
    @CFUNCTYPE(None, c_void_p, c_void_p, c_char_p, c_char_p, c_bool)
    def KEY_PROVIDER_PROXY(_rnp, app_ctx, identifier_type, identifier, is_secret):
        ctx = cast(app_ctx, POINTER(py_object)).contents.value
        identifier_type = identifier_type.decode("ascii")
        identifier = identifier.decode("utf-8")
        return ctx[0](ctx[1], identifier_type, identifier, is_secret)

    @staticmethod
    def _load_save_flags(public_keys, secret_keys):
        return _flags(
            [
                (public_keys, RNP_LOAD_SAVE_PUBLIC_KEYS),
                (secret_keys, RNP_LOAD_SAVE_SECRET_KEYS),
            ]
        )

    @staticmethod
    def _import_key_flags(public_keys, secret_keys, permissive, single):
        return _flags(
            [
                (public_keys, RNP_LOAD_SAVE_PUBLIC_KEYS),
                (secret_keys, RNP_LOAD_SAVE_SECRET_KEYS),
                (permissive, RNP_LOAD_SAVE_PERMISSIVE),
                (single, RNP_LOAD_SAVE_SINGLE),
            ]
        )
