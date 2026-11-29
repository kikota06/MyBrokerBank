# Arquitectura

Estructura plana: un módulo por responsabilidad, sin capas de interfaces intermedias.
La regla es que **la lógica de negocio no sabe nada de criptografía, base de datos ni
interfaz**, de modo que cada parte se puede probar y explicar por separado.

```text
src/mybrokerbank/
├── domain/        # Reglas de negocio puras (solo stdlib, sin I/O)
│   ├── money.py       # Money: céntimos enteros, nunca float
│   ├── order.py       # Order: orden inmutable + bytes canónicos que se firman
│   ├── portfolio.py   # Portfolio: saldo y posiciones; apply() devuelve una cartera nueva
│   ├── market.py      # PriceCatalog: tickers y precios ficticios
│   └── errors.py      # Jerarquía de errores (ValidationError, SecurityError...)
├── crypto.py      # Argon2id, AES-256-GCM, Ed25519
├── auth.py        # Registro e inicio de sesión
├── db.py          # Conexión SQLite, esquema y transaction() (todo o nada)
├── schema.sql     # Tablas: users, portfolios, orders, used_nonces
├── service.py     # Session, cartera cifrada, firmar/verificar/ejecutar órdenes, historial
├── cli.py         # Menú de consola: lee entrada y muestra resultados
└── config.py      # Parámetros NO secretos (ruta BD, saldo inicial, precios)
```

| Módulo | Puede importar |
|---|---|
| `domain/` | solo stdlib |
| `crypto.py` | `cryptography`, `argon2-cffi`, `domain.errors` |
| `db.py` | solo stdlib |
| `auth.py`, `service.py` | `domain`, `crypto`, `db`, `config` |
| `cli.py` | `service`, `domain`, `config` |

## Principios

- **Separación de responsabilidades:** cambiar la CLI por una GUI no toca la criptografía.
- **Inmutabilidad:** `Order` y `Portfolio` son `frozen`. Si la firma o la BD fallan
  después de `Portfolio.apply()`, la cartera original sigue intacta.
- **Dinero como enteros:** `Money` guarda céntimos.
- **Fallo seguro:** los `SecurityError` abortan la operación.
- **Atomicidad:** `db.transaction()` hace `BEGIN` / `COMMIT`, y `ROLLBACK` ante cualquier
  excepción: nunca quedan cambios a medias.

## Flujo de una orden (Fase 2)

1. CLI recibe ticker y cantidad → `service`.
2. `PriceCatalog` valida el ticker y fija el precio.
3. Se construye `Order` (valida cantidad) y se firma `order.canonical_bytes()`.
4. Se verifica la firma con la clave pública **almacenada** del usuario.
5. Se descifra la cartera, se aplica `Portfolio.apply(order)`.
6. Dentro de `transaction()`: se cifra y guarda la cartera y se inserta la orden
   (`order_id` único → anti-replay). Cualquier error ⇒ rollback.
