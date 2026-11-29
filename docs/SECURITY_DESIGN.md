# Diseño de seguridad

## Algoritmos y parámetros

| Propósito | Algoritmo | Parámetros | Librería |
|---|---|---|---|
| Hash de contraseña | Argon2id | t=3, m=64 MiB, p=4, sal 16 B, salida 32 B (RFC 9106) | `argon2-cffi` 25.1.0 |
| Derivación de KEK | Argon2id (raw), mismos parámetros | sal **distinta** a la del login, salida 32 B. Sin HKDF: la KEK tiene un único propósito | `argon2-cffi` |
| Cifrado de datos y claves | AES-256-GCM | clave 32 B, nonce 12 B aleatorio, tag 16 B | `cryptography` 50.0.2 |
| Firma de órdenes | Ed25519 | clave 32 B, firma 64 B | `cryptography` 50.0.2 |
| Aleatoriedad | CSPRNG del SO | `os.urandom` / `secrets` | stdlib |

> **Propuesta inicial.** Cada algoritmo y parámetro se compara con sus alternativas y se
> justifica al implementarlo (Paso 2); esta tabla se actualizará con la decisión final.

## Jerarquía de claves

```text
contraseña ──Argon2id(sal_login)──► password_hash            (solo autenticación)
contraseña ──Argon2id(sal_kek)──► KEK                         (solo en memoria)
KEK ──AES-GCM──► DEK cifrada           (BD)
KEK ──AES-GCM──► clave privada Ed25519 cifrada (BD)
DEK ──AES-GCM──► cartera e historial cifrados  (BD)
```

- La contraseña **nunca** se usa directamente como clave AES.
- Tras el login, DEK y clave privada se mantienen solo en memoria (`auth.Session`).

## Nonces

- Nonce de 96 bits generado con CSPRNG en cada cifrado.
- Tabla `used_nonces (key_id, nonce)` con clave primaria compuesta. Cada cifrado con la
  DEK (`key_id = dek:<user_id>`) registra su nonce dentro de la misma transacción; si se
  repite → `NonceReuseError` y rollback (se rechaza la operación; el usuario la reintenta).
- La KEK no usa la tabla: cifra exactamente dos valores, una sola vez, con una clave recién
  derivada (probabilidad de colisión 2⁻⁹⁶). El riesgo real de repetición está en la DEK.

## AAD

`mybrokerbank:v1:<tipo_registro>:<dueño>` (`crypto.aad`) vincula cada ciphertext a su tipo
y propietario; moverlo a otra columna u otro usuario hace fallar el tag. Las claves
envueltas usan `dek:<username>` y `signing-key:<username>`.

## Firma de órdenes

- Payload canónico: JSON UTF-8, claves ordenadas, separadores `,` y `:` sin espacios
  (`Order.canonical_bytes()`).
- Se verifica con la clave pública vinculada al usuario en el registro, nunca con una
  clave suministrada junto a la orden.
- `order_id` es `PRIMARY KEY` en `orders` → una orden repetida no se ejecuta dos veces.

## Fallo seguro

Cualquier `SecurityError` (credenciales, tag AEAD, firma, replay, nonce) aborta la
operación y hace rollback. Nunca se reemplaza una cartera ilegible por valores por defecto.

## Amenazas consideradas (resumen)

| Ataque | Mitigación |
|---|---|
| Robo de la BD y fuerza bruta offline | Argon2id con memoria alta; sin secretos en claro |
| Manipulación de ciphertext/tag | Autenticación AEAD (GCM) |
| Intercambio de ciphertexts entre usuarios | AAD con usuario y registro |
| Orden modificada tras firmar | Firma Ed25519 sobre bytes canónicos |
| Suplantación | Verificación con la clave pública almacenada del usuario autenticado |
| Sustituir la clave pública en la BD | En el login se comprueba que es la pareja de la clave privada |
| Replay de órdenes | Comprobación explícita de `order_id` + `PRIMARY KEY` + transacción |
| Orden autofirmada con precio inventado | El precio se compara con el catálogo antes de ejecutar |
| Restaurar una cartera cifrada antigua (rollback) | La cartera cifra el nº de órdenes; si no cuadra con `orders` → error |
| Borrar la cartera para "resetearla" a 10.000 € | Cartera ausente → error; nunca se recrea por defecto |
| Generador aleatorio defectuoso (nonce repetido) | `used_nonces` lo detecta y se aborta sin cambios |

## Fuera de alcance

SO comprometido, volcado de memoria del proceso, PKI real, recuperación de contraseña.
Un atacante con escritura en la BD puede restaurar una **copia completa y coherente** anterior
(o borrar la última orden y restaurar la cartera previa a la vez): sin un contador monótono en
hardware o servidor de confianza, ningún diseño local puede detectarlo.
AES-GCM no aporta no repudio; eso corresponde a la firma.
