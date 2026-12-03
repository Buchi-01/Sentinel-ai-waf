"""
intelligence/pqc_security.py

Post-Quantum Cryptography module using CRYSTALS-Kyber (standardised by
NIST as ML-KEM, FIPS 203). Kyber is a Key Encapsulation Mechanism (KEM),
not a general-purpose cipher -- it's used here to establish a shared
symmetric key between two parties in a way that stays secure even against
an attacker with a large-scale quantum computer, unlike classical
key-exchange schemes (RSA, ECDH) which Shor's algorithm can break.

Where this fits into SentinelAI-WAF:
  * The server holds a long-term Kyber keypair (public "encapsulation" key
    + private "decapsulation" key), generated once at startup.
  * A client wanting to receive sensitive data (e.g. an exported audit log)
    can encapsulate a fresh shared secret against the server's public key.
  * That shared secret is fed into HKDF to derive an AES-256-GCM key, which
    is used to symmetrically encrypt the actual payload (Kyber itself only
    exchanges ~32 bytes of key material -- it isn't used to encrypt bulk
    data directly).
  * Only the holder of the server's private key can decapsulate and
    recover the same shared secret, so only the WAF itself (or an admin
    holding the private key) can decrypt exported logs.

This demonstrates "quantum-safe" data-at-rest / data-in-transit protection
for the WAF's most sensitive artifact: its own audit trail.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768

AES_KEY_LENGTH_BYTES = 32   # AES-256
NONCE_LENGTH_BYTES = 12     # standard AES-GCM nonce size


@dataclass
class KyberKeypair:
    """A server-side ML-KEM-768 (Kyber) keypair.

    encapsulation_key: safe to share publicly -- clients use this to
        generate a shared secret they can send you.
    decapsulation_key: must be kept private -- only this key can recover
        the shared secret from a ciphertext, i.e. this is what lets the
        WAF (and only the WAF) decrypt anything encrypted against its
        public key.
    """
    encapsulation_key: bytes
    decapsulation_key: bytes

    def public_key_b64(self) -> str:
        return base64.b64encode(self.encapsulation_key).decode("ascii")


@dataclass
class EncryptedPayload:
    """A Kyber-KEM-wrapped, AES-256-GCM-encrypted blob."""
    kem_ciphertext_b64: str   # what the recipient needs to decapsulate the shared secret
    nonce_b64: str
    ciphertext_b64: str

    def to_dict(self) -> dict:
        return {
            "kem_ciphertext": self.kem_ciphertext_b64,
            "nonce": self.nonce_b64,
            "ciphertext": self.ciphertext_b64,
            "algorithm": "ML-KEM-768 (CRYSTALS-Kyber) + HKDF-SHA256 + AES-256-GCM",
        }


def _derive_aes_key(shared_secret: bytes, context: bytes = b"sentinel-ai-waf-pqc") -> bytes:
    """HKDF-expands the raw Kyber shared secret into a proper AES-256 key.
    Kyber's shared secret is already uniformly random, but running it
    through HKDF is standard practice -- it lets us safely derive multiple
    independent keys from one KEM exchange if needed later, and binds the
    key to an application-specific context string."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_LENGTH_BYTES,
        salt=None,
        info=context,
    )
    return hkdf.derive(shared_secret)


class PQCSecurityManager:
    """Generates the WAF's long-term Kyber keypair and exposes
    encrypt-to-server / decrypt-with-server-key operations."""

    def __init__(self) -> None:
        self._keypair = self._generate_server_keypair()

    @staticmethod
    def _generate_server_keypair() -> KyberKeypair:
        encapsulation_key, decapsulation_key = ML_KEM_768.keygen()
        return KyberKeypair(
            encapsulation_key=encapsulation_key,
            decapsulation_key=decapsulation_key,
        )

    def rotate_keypair(self) -> None:
        """Generates a brand new server keypair (model-versioning-style
        key rotation). Any data encrypted under the old public key will no
        longer be decryptable -- callers must re-fetch the new public key."""
        self._keypair = self._generate_server_keypair()

    def public_key_b64(self) -> str:
        return self._keypair.public_key_b64()

    def encrypt_for_server(self, plaintext: bytes) -> EncryptedPayload:
        """Encapsulates a fresh shared secret against the server's own
        public key, derives an AES key from it, and encrypts `plaintext`.
        Used server-side to produce a quantum-safe encrypted export that
        only this same server (holder of the private key) can later read."""
        shared_secret, kem_ciphertext = ML_KEM_768.encaps(self._keypair.encapsulation_key)
        aes_key = _derive_aes_key(shared_secret)

        nonce = os.urandom(NONCE_LENGTH_BYTES)
        aesgcm = AESGCM(aes_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)

        return EncryptedPayload(
            kem_ciphertext_b64=base64.b64encode(kem_ciphertext).decode("ascii"),
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )

    def decrypt_with_server_key(self, payload: EncryptedPayload) -> bytes:
        """Reverses encrypt_for_server: decapsulates the shared secret
        using the server's private key, re-derives the AES key, and
        decrypts. Only possible because this manager holds the private
        (decapsulation) key -- this is the quantum-safe guarantee."""
        kem_ciphertext = base64.b64decode(payload.kem_ciphertext_b64)
        nonce = base64.b64decode(payload.nonce_b64)
        ciphertext = base64.b64decode(payload.ciphertext_b64)

        shared_secret = ML_KEM_768.decaps(self._keypair.decapsulation_key, kem_ciphertext)
        aes_key = _derive_aes_key(shared_secret)

        aesgcm = AESGCM(aes_key)
        return aesgcm.decrypt(nonce, ciphertext, associated_data=None)

    def encrypt_for_external_public_key(self, plaintext: bytes, external_public_key_b64: str) -> EncryptedPayload:
        """Encrypts data so that ONLY the holder of the given external
        Kyber private key can read it -- e.g. the WAF encrypting an export
        for a specific analyst's device rather than itself."""
        external_ek = base64.b64decode(external_public_key_b64)
        shared_secret, kem_ciphertext = ML_KEM_768.encaps(external_ek)
        aes_key = _derive_aes_key(shared_secret)

        nonce = os.urandom(NONCE_LENGTH_BYTES)
        aesgcm = AESGCM(aes_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)

        return EncryptedPayload(
            kem_ciphertext_b64=base64.b64encode(kem_ciphertext).decode("ascii"),
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )


_pqc_manager_instance: PQCSecurityManager | None = None


def get_pqc_manager() -> PQCSecurityManager:
    global _pqc_manager_instance
    if _pqc_manager_instance is None:
        _pqc_manager_instance = PQCSecurityManager()
    return _pqc_manager_instance