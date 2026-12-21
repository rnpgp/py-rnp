import rnp


def allow_legacy_encryption(lib):
    """Override the deprecation of RSA and ElGamal encryption.

    librnp's default security profile marks these public-key algorithms as
    deprecated for encryption; override them so the legacy test keyrings stay
    usable and the tests exercise the binding surface.
    """
    if not rnp.check("have-security-rule-enumeration"):
        # Older librnp has no profile-based encryption restrictions and
        # rejects public-key security rules.
        return
    for algo in ("RSA", "ELGAMAL"):
        lib.add_security_rule(
            "public key algorithm",
            algo,
            rnp.RNP_SECURITY_DEFAULT,
            from_time=0,
            flags=rnp.RNP_SECURITY_OVERRIDE,
        )


def allow_sha1_signing(lib):
    """Allow creating SHA1 signatures where the security profile forbids them.

    Newer librnp releases restrict SHA1 for signing as well as verification;
    limit the override to the signing action so verification stays rejected.
    Older librnp releases without action flags reject the rule, which is fine:
    they allow SHA1 signing by default.
    """
    try:
        lib.add_security_rule(
            "hash algorithm",
            "SHA1",
            rnp.RNP_SECURITY_DEFAULT,
            from_time=0,
            flags=rnp.RNP_SECURITY_OVERRIDE | rnp.RNP_SECURITY_SIGN_DATA,
        )
    except rnp.RnpException:
        pass
