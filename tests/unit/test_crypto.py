import pytest

from securebroker.crypto import (
    aad,
    decrypt,
    derive_kek,
    encrypt,
    new_aes_key,
    new_salt,
    new_signing_keypair,
    public_key_of,
    sign,
    verify_signature,
)
from securebroker.domain.errors import DecryptionError, SignatureVerificationError

AAD = aad("portfolio", "alice")
SECRET = b"saldo: 10000 EUR"


def flip_byte(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


# --- KEK ---------------------------------------------------------------------------------


def test_kek_is_256_bits_and_reproducible_with_same_password_and_salt() -> None:
    salt = new_salt()
    kek = derive_kek("password-1", salt)
    assert len(kek) == 32
    assert derive_kek("password-1", salt) == kek


def test_kek_changes_with_password_or_salt() -> None:
    salt = new_salt()
    kek = derive_kek("password-1", salt)
    assert derive_kek("password-2", salt) != kek
    assert derive_kek("password-1", new_salt()) != kek


# --- AES-256-GCM -------------------------------------------------------------------------


def test_encrypt_then_decrypt_returns_original() -> None:
    key = new_aes_key()
    nonce, ciphertext = encrypt(key, SECRET, AAD)
    assert SECRET not in ciphertext
    assert len(ciphertext) == len(SECRET) + 16  # + tag GCM
    assert decrypt(key, nonce, ciphertext, AAD) == SECRET


def test_each_encryption_uses_a_fresh_96_bit_nonce() -> None:
    key = new_aes_key()
    nonces = {encrypt(key, SECRET, AAD)[0] for _ in range(1000)}
    assert len(nonces) == 1000
    assert all(len(n) == 12 for n in nonces)


@pytest.mark.security
def test_modified_ciphertext_is_rejected() -> None:
    key = new_aes_key()
    nonce, ciphertext = encrypt(key, SECRET, AAD)
    with pytest.raises(DecryptionError):
        decrypt(key, nonce, flip_byte(ciphertext, 0), AAD)


@pytest.mark.security
def test_modified_tag_is_rejected() -> None:
    key = new_aes_key()
    nonce, ciphertext = encrypt(key, SECRET, AAD)
    with pytest.raises(DecryptionError):
        decrypt(key, nonce, flip_byte(ciphertext, -1), AAD)


@pytest.mark.security
def test_modified_nonce_is_rejected() -> None:
    key = new_aes_key()
    nonce, ciphertext = encrypt(key, SECRET, AAD)
    with pytest.raises(DecryptionError):
        decrypt(key, flip_byte(nonce, 0), ciphertext, AAD)


@pytest.mark.security
def test_wrong_key_is_rejected() -> None:
    nonce, ciphertext = encrypt(new_aes_key(), SECRET, AAD)
    with pytest.raises(DecryptionError):
        decrypt(new_aes_key(), nonce, ciphertext, AAD)


@pytest.mark.security
def test_ciphertext_moved_to_another_owner_is_rejected() -> None:
    key = new_aes_key()
    nonce, ciphertext = encrypt(key, SECRET, aad("portfolio", "alice"))
    with pytest.raises(DecryptionError):
        decrypt(key, nonce, ciphertext, aad("portfolio", "bob"))


# --- Ed25519 -----------------------------------------------------------------------------


def test_signing_keypair_has_32_byte_keys_and_is_unique() -> None:
    private_key, public_key = new_signing_keypair()
    assert len(private_key) == len(public_key) == 32
    assert new_signing_keypair()[0] != private_key


MESSAGE = b'{"quantity":10}'


def test_signature_is_64_bytes_deterministic_and_verifies() -> None:
    private_key, public_key = new_signing_keypair()
    signature = sign(private_key, MESSAGE)
    assert len(signature) == 64
    assert sign(private_key, MESSAGE) == signature  # sin aleatorio por firma (≠ ECDSA)
    verify_signature(public_key, MESSAGE, signature)  # no lanza


@pytest.mark.security
@pytest.mark.parametrize(
    "tamper",
    [
        lambda msg, sig: (b'{"quantity":100}', sig),  # mensaje cambiado
        lambda msg, sig: (msg, flip_byte(sig, 0)),  # firma cambiada
        lambda msg, sig: (msg, sig[:-1]),  # firma truncada
        lambda msg, sig: (msg, b""),  # sin firma
    ],
    ids=["message", "signature", "truncated", "empty"],
)
def test_tampered_message_or_signature_is_rejected(tamper) -> None:
    private_key, public_key = new_signing_keypair()
    message, signature = tamper(MESSAGE, sign(private_key, MESSAGE))
    with pytest.raises(SignatureVerificationError):
        verify_signature(public_key, message, signature)


@pytest.mark.security
def test_signature_from_another_key_is_rejected() -> None:
    private_key, _ = new_signing_keypair()
    _, other_public_key = new_signing_keypair()
    with pytest.raises(SignatureVerificationError):
        verify_signature(other_public_key, MESSAGE, sign(private_key, MESSAGE))


def test_public_key_of_matches_generated_pair() -> None:
    private_key, public_key = new_signing_keypair()
    assert public_key_of(private_key) == public_key


@pytest.mark.security
@pytest.mark.parametrize("bad_nonce", [b"", b"\x00" * 3], ids=["empty", "too-short"])
def test_malformed_nonce_is_rejected_as_decryption_error(bad_nonce: bytes) -> None:
    key = new_aes_key()
    _, ciphertext = encrypt(key, SECRET, AAD)
    with pytest.raises(DecryptionError):
        decrypt(key, bad_nonce, ciphertext, AAD)


@pytest.mark.security
def test_malformed_public_key_is_rejected_as_signature_error() -> None:
    private_key, _ = new_signing_keypair()
    with pytest.raises(SignatureVerificationError):
        verify_signature(b"\x00", MESSAGE, sign(private_key, MESSAGE))
