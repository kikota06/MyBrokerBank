import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from securebroker.auth import login, register
from securebroker.crypto import hash_password, new_signing_keypair, verify_password
from securebroker.domain.errors import (
    AuthenticationError,
    DecryptionError,
    SecurityError,
    UserAlreadyExistsError,
    ValidationError,
)

PASSWORD = "correct horse battery"


# --- Primitiva: hash Argon2id -------------------------------------------------------


def test_hash_uses_argon2id_with_rfc9106_parameters() -> None:
    assert hash_password(PASSWORD).startswith("$argon2id$v=19$m=65536,t=3,p=4$")


def test_same_password_gives_different_hashes_thanks_to_salt() -> None:
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


def test_verify_accepts_right_and_rejects_wrong_password() -> None:
    stored = hash_password(PASSWORD)
    assert verify_password(stored, PASSWORD)
    assert not verify_password(stored, PASSWORD + "x")


@pytest.mark.security
def test_corrupted_hash_fails_safely() -> None:
    assert not verify_password("esto-no-es-un-hash", PASSWORD)


# --- Registro y login ----------------------------------------------------------------


def test_register_then_login(db: sqlite3.Connection) -> None:
    user_id = register(db, "alice", PASSWORD)
    assert login(db, "alice", PASSWORD).user_id == user_id


@pytest.mark.security
def test_database_never_stores_plaintext_password(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    stored = db.execute("SELECT password_hash FROM users").fetchone()[0]
    assert PASSWORD not in stored
    assert stored.startswith("$argon2id$")


@pytest.mark.security
@pytest.mark.parametrize(("username", "password"), [("alice", "wrong-password"), ("bob", PASSWORD)])
def test_wrong_credentials_are_rejected_with_same_message(
    db: sqlite3.Connection, username: str, password: str
) -> None:
    register(db, "alice", PASSWORD)
    with pytest.raises(AuthenticationError, match="Usuario o contraseña incorrectos"):
        login(db, username, password)


@pytest.mark.security
def test_tampered_hash_in_database_blocks_login(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    db.execute("UPDATE users SET password_hash = ?", (hash_password("attacker-pass"),))
    with pytest.raises(AuthenticationError):
        login(db, "alice", PASSWORD)


def test_duplicate_username_is_rejected(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    with pytest.raises(UserAlreadyExistsError):
        register(db, "alice", "another password")


@pytest.mark.parametrize(
    ("username", "password"),
    [
        ("   ", PASSWORD),  # vacío
        ("al", PASSWORD),  # demasiado corto
        ("a" * 33, PASSWORD),  # demasiado largo
        ("ali:ce", PASSWORD),  # ':' es el separador del AAD
        ("ali ce", PASSWORD),  # espacios
        ("alice", "short"),  # contraseña corta
        ("alice", "a" * 14),  # 14 < mínimo
    ],
)
def test_invalid_input_is_rejected(db: sqlite3.Connection, username: str, password: str) -> None:
    with pytest.raises(ValidationError):
        register(db, username, password)


# --- Claves del usuario ------------------------------------------------------------------


def user_row(db: sqlite3.Connection, username: str) -> sqlite3.Row:
    return db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def test_login_unlocks_the_keys_created_at_registration(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    session = login(db, "alice", PASSWORD)
    stored_public_key = user_row(db, "alice")["public_key"]
    derived = Ed25519PrivateKey.from_private_bytes(session.private_key).public_key()
    assert derived.public_bytes_raw() == stored_public_key
    assert len(session.dek) == 32


@pytest.mark.security
def test_database_never_stores_keys_in_clear(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    session = login(db, "alice", PASSWORD)
    row_bytes = b"".join(v for v in user_row(db, "alice") if isinstance(v, bytes))
    assert session.dek not in row_bytes
    assert session.private_key not in row_bytes


@pytest.mark.security
def test_tampered_wrapped_key_blocks_login(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    wrapped = user_row(db, "alice")["wrapped_dek"]
    db.execute("UPDATE users SET wrapped_dek = ?", (wrapped[:-1] + bytes([wrapped[-1] ^ 1]),))
    with pytest.raises(DecryptionError):
        login(db, "alice", PASSWORD)


@pytest.mark.security
def test_swapped_wrapped_keys_are_rejected_thanks_to_aad(db: sqlite3.Connection) -> None:
    # Misma KEK, pero la DEK cifrada se coloca donde iba la clave privada: el AAD no cuadra.
    register(db, "alice", PASSWORD)
    db.execute("UPDATE users SET wrapped_private_key = wrapped_dek, private_key_nonce = dek_nonce")
    with pytest.raises(DecryptionError):
        login(db, "alice", PASSWORD)


@pytest.mark.security
def test_keys_copied_from_another_user_are_rejected(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    register(db, "bob", "bob-long-password")
    db.execute(
        """UPDATE users SET (dek_nonce, wrapped_dek) =
           (SELECT dek_nonce, wrapped_dek FROM users WHERE username = 'bob')
           WHERE username = 'alice'"""
    )
    with pytest.raises(DecryptionError):
        login(db, "alice", PASSWORD)


@pytest.mark.security
def test_replaced_public_key_is_detected_at_login(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    db.execute("UPDATE users SET public_key = ?", (new_signing_keypair()[1],))
    with pytest.raises(SecurityError, match="clave pública"):
        login(db, "alice", PASSWORD)


@pytest.mark.security
def test_corrupted_kek_salt_fails_safely(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    db.execute("UPDATE users SET kek_salt = x'00'")  # demasiado corta para Argon2
    with pytest.raises(DecryptionError):
        login(db, "alice", PASSWORD)


@pytest.mark.security
def test_session_never_prints_its_keys(db: sqlite3.Connection) -> None:
    register(db, "alice", PASSWORD)
    session = login(db, "alice", PASSWORD)
    shown = repr(session)
    assert "alice" in shown
    for secret in (session.dek, session.private_key):
        assert repr(secret) not in shown
        assert secret.hex() not in shown
