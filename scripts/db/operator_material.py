"""Validation of deployment-owned ASP.NET Identity v3 password and TOTP material."""
import base64
import binascii
import struct


def validate_factor(password_hash, totp_secret):
    try:
        material = base64.b64decode(password_hash, validate=True)
        if len(material) < 13 or material[0] != 1:
            raise ValueError("Identity V3 password descriptor required.")
        prf, rounds, salt_length = struct.unpack(">III", material[1:13])
        if prf != 2 or not 100_000 <= rounds <= 2_000_000 or salt_length < 16:
            raise ValueError("PBKDF2-HMAC-SHA512 parameters outside deployment policy.")
        if len(material) - 13 - salt_length < 32:
            raise ValueError("Password descriptor has an incomplete hash.")
        key = base64.b32decode(totp_secret, casefold=True)
        if not 20 <= len(key) <= 64:
            raise ValueError("Authenticator key length outside deployment policy.")
    except (binascii.Error, TypeError, ValueError, struct.error):
        raise SystemExit("Invalid operator credential material.") from None
