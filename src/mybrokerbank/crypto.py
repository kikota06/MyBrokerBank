"""Primitivas criptográficas: envoltorios finos sobre librerías auditadas, nunca cripto propia.

Con ``--debug`` cada operación deja un mensaje con su algoritmo y sus longitudes de clave,
nonce, tag y firma. Nunca se registran claves, contraseñas ni datos en claro.
"""

from __future__ import annotations

import logging
from os import urandom

from argon2 import PasswordHasher
from argon2.exceptions import HashingError, InvalidHashError, VerificationError
from argon2.low_level import hash_secret_raw
from argon2.profiles import RFC_9106_LOW_MEMORY
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mybrokerbank.domain.errors import DecryptionError, SignatureVerificationError

log = logging.getLogger(__name__)

# Argon2id, t=3, m=64 MiB, p=4, sal de 16 B, salida de 32 B (RFC 9106, 2.ª recomendación).
ARGON2 = RFC_9106_LOW_MEMORY
ARGON2_DESC = (
    f"Argon2id (t={ARGON2.time_cost}, m={ARGON2.memory_cost // 1024} MiB, "
    f"p={ARGON2.parallelism}, sal {ARGON2.salt_len * 8} bits)"
)
NONCE_LENGTH = 12  # 96 bits: el tamaño para el que está diseñado GCM (NIST SP 800-38D)

_password_hasher = PasswordHasher.from_parameters(ARGON2)


# --- Contraseñas (login) ---------------------------------------------------------------


def hash_password(password: str) -> str:
    """Devuelve el hash en formato PHC: ``$argon2id$v=19$m=...,t=...,p=...$<sal>$<hash>``."""
    password_hash = _password_hasher.hash(password)
    log.debug("%s: hash de contraseña de %d bits generado", ARGON2_DESC, ARGON2.hash_len * 8)
    return password_hash


def verify_password(password_hash: str, password: str) -> bool:
    """True solo si la contraseña corresponde al hash; ante cualquier fallo, False."""
    try:
        valid = _password_hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        valid = False
    log.debug("%s: contraseña %s", ARGON2_DESC, "verificada OK" if valid else "RECHAZADA")
    return valid


# --- Derivación de la KEK (clave que cifra claves) -------------------------------------


def new_salt() -> bytes:
    return urandom(ARGON2.salt_len)


def derive_kek(password: str, salt: bytes) -> bytes:
    """Argon2id en modo *raw*: 32 bytes de clave. La sal debe ser DISTINTA a la del login."""
    try:
        kek = hash_secret_raw(
            password.encode(),
            salt,
            time_cost=ARGON2.time_cost,
            memory_cost=ARGON2.memory_cost,
            parallelism=ARGON2.parallelism,
            hash_len=ARGON2.hash_len,
            type=ARGON2.type,
        )
    except HashingError:  # sal con formato inválido: datos del usuario manipulados
        raise DecryptionError("Datos de claves manipulados.") from None
    log.debug("%s raw: KEK de %d bits derivada (solo en memoria)", ARGON2_DESC, len(kek) * 8)
    return kek


# --- Cifrado autenticado AES-256-GCM ---------------------------------------------------


def new_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aad(record_type: str, owner: str, record_id: str = "") -> bytes:
    """Datos asociados: atan el ciphertext a su tipo, dueño y registro (moverlo rompe el tag)."""
    return f"mybrokerbank:v1:{record_type}:{owner}:{record_id}".encode()


def encrypt(key: bytes, plaintext: bytes, associated_data: bytes) -> tuple[bytes, bytes]:
    """Devuelve ``(nonce, ciphertext)``. El ciphertext lleva el tag de 16 B al final."""
    nonce = urandom(NONCE_LENGTH)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    log.debug(
        "AES-%d-GCM cifrar: nonce %d bits, tag 128 bits, AAD '%s', %d B -> %d B",
        len(key) * 8,
        len(nonce) * 8,
        associated_data.decode(),
        len(plaintext),
        len(ciphertext),
    )
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
    """Devuelve el plaintext o lanza ``DecryptionError``. Nunca devuelve datos a medias."""
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except (InvalidTag, ValueError):  # ValueError: nonce o clave con longitud inválida
        log.debug("AES-%d-GCM descifrar: tag INVÁLIDO -> datos rechazados", len(key) * 8)
        raise DecryptionError("Datos cifrados manipulados o clave incorrecta.") from None
    log.debug(
        "AES-%d-GCM descifrar: tag de 128 bits verificado OK, AAD '%s'",
        len(key) * 8,
        associated_data.decode(),
    )
    return plaintext


# --- Firma Ed25519 ---------------------------------------------------------------------


def new_signing_keypair() -> tuple[bytes, bytes]:
    """Devuelve ``(clave_privada, clave_publica)``, 32 bytes cada una."""
    private_key = Ed25519PrivateKey.generate()
    log.debug("Ed25519: par de claves generado (privada 256 bits, pública 256 bits)")
    return private_key.private_bytes_raw(), private_key.public_key().public_bytes_raw()


def public_key_of(private_key: bytes) -> bytes:
    """Clave pública que corresponde a una clave privada Ed25519."""
    return Ed25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes_raw()


def sign(private_key: bytes, message: bytes) -> bytes:
    """Firma de 64 bytes. Ed25519 es determinista: no necesita un aleatorio por firma."""
    signature = Ed25519PrivateKey.from_private_bytes(private_key).sign(message)
    log.debug(
        "Ed25519 (clave 256 bits): firma de %d bits generada sobre %d B",
        len(signature) * 8,
        len(message),
    )
    return signature


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> None:
    """No devuelve nada si la firma es válida; si no, lanza ``SignatureVerificationError``."""
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):  # ValueError: clave pública con longitud inválida
        log.debug("Ed25519 (clave 256 bits): firma RECHAZADA")
        raise SignatureVerificationError("Firma no válida.") from None
    log.debug("Ed25519 (clave 256 bits): firma de %d bits verificada OK", len(signature) * 8)
