# Guion de demostración (~10 minutos)

Preparación (una vez):

```powershell
.venv\Scripts\Activate.ps1
Remove-Item data\securebroker.db -ErrorAction SilentlyContinue   # empezar de cero
```

## 1. Uso normal (`python -m securebroker --debug`)

Con `--debug` cada operación criptográfica muestra su algoritmo, longitudes y resultado
(nunca claves). Sin la opción, el menú es el mismo pero sin esas líneas.

1. **[1] Registrarse** como `alice` y como `bob` (contraseña ≥ 15 caracteres).
   Explicar: hash Argon2id + KEK + DEK + par Ed25519 + cartera cifrada de 10.000 EUR.
2. **[2] Iniciar sesión** como `bob` con contraseña incorrecta → `[SEGURIDAD]`, mismo
   mensaje que con un usuario inexistente.
3. Iniciar sesión como `alice` → claves desenvueltas en memoria.
4. **[2] Comprar** `AAPL` × 10 → "Orden firmada, verificada y ejecutada".
5. **[3] Vender** `AAPL` × 4; **[1] Cartera** → saldo y 6 títulos.
6. Entradas inválidas: ticker `TSLA`, cantidad `0`, comprar `MSFT` × 1000, vender `NVDA`.
7. **[4] Historial** → cada orden descifrada y con firma re-verificada.
8. **[9] Cerrar sesión**, volver a entrar → los datos siguen ahí.

## 2. Lo que vería un atacante que roba la BD

```powershell
python -m securebroker inspect
```

Solo hashes Argon2id (con sal y parámetros visibles), claves envueltas de 48 B
(32 B + 16 B de tag), carteras y órdenes cifradas, claves públicas, firmas y nonces
únicos en `used_nonces`. Ninguna contraseña, clave privada, saldo ni ticker en claro.

## 3. Ataques controlados

```powershell
pytest -m security -v
```

| Ataque | Test |
|---|---|
| Ciphertext / tag / nonce modificado | `test_crypto.py::test_modified_*` |
| Cartera de otro usuario (AAD) | `test_portfolio_copied_from_another_user_is_rejected` |
| Restaurar cartera antigua (rollback) | `test_restoring_an_old_portfolio_is_detected` |
| Cantidad cambiada tras firmar | `test_quantity_changed_after_signing_is_rejected` |
| Orden a nombre de otro (suplantación) | `test_order_in_someone_elses_name_is_rejected` |
| Precio inventado con firma propia | `test_self_signed_order_with_fake_price_is_rejected` |
| Replay de una orden firmada | `test_replayed_order_executes_only_once` |
| Nonce repetido (CSPRNG roto) | `test_nonce_collision_is_detected_and_nothing_changes` |
| Fallo a mitad de operación (atomicidad) | `test_failure_after_saving_the_order_rolls_everything_back` |

## 4. Ataque manual en directo (opcional)

Con la sesión de `alice` cerrada, alterar un byte de su cartera:

```powershell
python -c "import sqlite3; c=sqlite3.connect('data/securebroker.db'); b=bytearray(c.execute('select encrypted_payload from portfolios where user_id=1').fetchone()[0]); b[0]^=1; c.execute('update portfolios set encrypted_payload=? where user_id=1',(bytes(b),)); c.commit()"
```

Entrar como `alice` → **[1] Cartera** → `[SEGURIDAD] Operación rechazada: Datos cifrados
manipulados o clave incorrecta.`
