from collections.abc import Iterator
from pathlib import Path

import pytest

from securebroker import cli, config
from securebroker.auth import login
from securebroker.db import connect


def test_prices_command_lists_fictional_symbols(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["prices"]) == 0
    output = capsys.readouterr().out
    for symbol in ("AAPL", "GOOGL", "MSFT", "NVDA"):
        assert symbol in output


def run_menu(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    answers: list[str],
    command: str = "menu",
    debug: bool = False,
) -> None:
    """Ejecuta la CLI respondiendo a input()/getpass() con ``answers`` en orden."""
    monkeypatch.setattr(config, "DATABASE_PATH", tmp_path / "test.db")
    replies: Iterator[str] = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _="": next(replies))
    monkeypatch.setattr(cli, "getpass", lambda _="": next(replies))
    assert cli.main([command, *(["--debug"] if debug else [])]) == 0


def test_full_demo_session(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_menu(
        monkeypatch,
        tmp_path,
        # registro, login, comprar, vender, cartera, historial, error, cerrar sesión, salir
        ["1", "alice", "alice-long-password", "2", "alice", "alice-long-password",
         "2", "aapl", "3", "3", "AAPL", "1", "1", "4", "2", "TSLA", "1", "9", "0"],
    )  # fmt: skip
    output = capsys.readouterr().out
    assert "Usuario creado" in output
    assert "COMPRA 3 AAPL" in output
    assert "VENTA 1 AAPL" in output
    assert "AAPL       2 títulos" in output
    assert output.count("[firma Ed25519 OK]") == 2
    assert "Ticker desconocido" in output
    assert "Sesión cerrada" in output


def test_wrong_password_is_reported_as_security_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_menu(monkeypatch, tmp_path, ["1", "bob", "bob-long-password", "2", "bob", "nope", "0"])
    assert "[SEGURIDAD] Operación rechazada: Usuario o contraseña" in capsys.readouterr().out


def test_inspect_shows_only_hashes_and_ciphertexts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_menu(monkeypatch, tmp_path, ["1", "carol", "carol-long-password", "0"])
    capsys.readouterr()
    run_menu(monkeypatch, tmp_path, [], command="inspect")
    output = capsys.readouterr().out
    assert "$argon2id$" in output
    assert "carol-long-password" not in output
    assert "== portfolios (1 filas)" in output


DEBUG_SESSION = ["1", "dave", "dave-secret-pass", "2", "dave", "dave-secret-pass", "2", "AAPL", "1",
                 "4", "9", "0"]  # fmt: skip


def test_debug_shows_algorithms_and_key_lengths_but_no_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_menu(monkeypatch, tmp_path, DEBUG_SESSION, debug=True)
    output = capsys.readouterr().out
    for expected in (
        "Argon2id (t=3, m=64 MiB, p=4, sal 128 bits)",
        "KEK de 256 bits",
        "AES-256-GCM cifrar: nonce 96 bits, tag 128 bits",
        "AES-256-GCM descifrar: tag de 128 bits verificado OK",
        "Ed25519 (clave 256 bits): firma de 512 bits generada",
        "Ed25519 (clave 256 bits): firma de 512 bits verificada OK",
    ):
        assert expected in output
    assert "dave-secret-pass" not in output
    session = login(connect(tmp_path / "test.db"), "dave", "dave-secret-pass")
    for secret in (session.dek, session.private_key):
        assert secret.hex() not in output


def test_without_debug_no_crypto_messages_are_shown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_menu(monkeypatch, tmp_path, DEBUG_SESSION)
    assert "[debug]" not in capsys.readouterr().out
