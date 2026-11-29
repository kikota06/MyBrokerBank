"""Registro e inicio de sesión de usuarios, con generación y desbloqueo de sus claves."""

from __future__ import annotations

import re
import sqlite3

from mybrokerbank.config import INITIAL_BALANCE
from mybrokerbank.crypto import (
    aad,
    decrypt,
    derive_kek,
    encrypt,
    hash_password,
    new_aes_key,
    new_salt,
    new_signing_keypair,
    public_key_of,
    verify_password,
)
from mybrokerbank.db import transaction
from mybrokerbank.domain.errors import (
    AuthenticationError,
    SecurityError,
    UserAlreadyExistsError,
    ValidationError,
)
from mybrokerbank.domain.portfolio import Portfolio
from mybrokerbank.service import Session, save_portfolio

MIN_PASSWORD_LENGTH = 15  # NIST SP 800-63B-4: contraseña como único factor
# Sin ':' (separador del AAD) ni espacios: el nombre forma parte de los datos autenticados.
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{3,32}")


def register(connection: sqlite3.Connection, username: str, password: str) -> int:
    """Crea el usuario (hash de login + claves envueltas) y su cartera inicial cifrada."""
    username = username.strip()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValidationError("Usuario: de 3 a 32 letras, números, '_', '.' o '-'.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Contraseña demasiado corta (mínimo {MIN_PASSWORD_LENGTH}).")

    password_hash = hash_password(password)  # para comprobar el login (lleva su propia sal)
    kek_salt = new_salt()  # otra sal: la KEK no se puede sacar del hash guardado
    kek = derive_kek(password, kek_salt)
    dek = new_aes_key()
    private_key, public_key = new_signing_keypair()
    dek_nonce, wrapped_dek = encrypt(kek, dek, aad("dek", username))
    pk_nonce, wrapped_pk = encrypt(kek, private_key, aad("signing-key", username))

    try:
        with transaction(connection):
            cursor = connection.execute(
                """INSERT INTO users (username, password_hash, kek_salt, public_key,
                       dek_nonce, wrapped_dek, private_key_nonce, wrapped_private_key)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    username,
                    password_hash,
                    kek_salt,
                    public_key,
                    dek_nonce,
                    wrapped_dek,
                    pk_nonce,
                    wrapped_pk,
                ),
            )
            session = Session(cursor.lastrowid, username, dek, private_key)
            save_portfolio(connection, session, Portfolio(INITIAL_BALANCE))
    except sqlite3.IntegrityError:
        raise UserAlreadyExistsError("Ese nombre de usuario ya existe.") from None
    return session.user_id


def login(connection: sqlite3.Connection, username: str, password: str) -> Session:
    """Comprueba la contraseña y desenvuelve las claves del usuario."""
    row = connection.execute(
        "SELECT * FROM users WHERE username = ?", (username.strip(),)
    ).fetchone()
    # Mismo mensaje si no existe el usuario o falla la contraseña: no damos pistas.
    if row is None or not verify_password(row["password_hash"], password):
        raise AuthenticationError("Usuario o contraseña incorrectos.")

    kek = derive_kek(password, row["kek_salt"])
    owner = row["username"]
    dek = decrypt(kek, row["dek_nonce"], row["wrapped_dek"], aad("dek", owner))
    private_key = decrypt(
        kek, row["private_key_nonce"], row["wrapped_private_key"], aad("signing-key", owner)
    )
    # La clave pública de la BD verifica las firmas: debe ser la pareja de la clave privada.
    if public_key_of(private_key) != row["public_key"]:
        raise SecurityError("La clave pública guardada no corresponde a este usuario.")
    return Session(row["id"], owner, dek, private_key)
