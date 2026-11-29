# Decisiones de diseño y su justificación

Cada decisión del proyecto con las alternativas consideradas, el motivo de la elección,
dónde está en el código y la pregunta que probablemente hará el tribunal.
Complementa a [SECURITY_DESIGN.md](SECURITY_DESIGN.md) (qué se usa) explicando **por qué**.

> Las cifras de OWASP, NIST y los RFC están citadas de memoria: contrastarlas con la
> fuente original antes de copiarlas en la memoria.

## Resumen

| # | Decisión | Elegido | Alternativa más seria |
|---|---|---|---|
| 1 | Hash de contraseñas | Argon2id | scrypt / bcrypt |
| 2 | Parámetros de Argon2id | t=3, m=64 MiB, p=4 (RFC 9106) | t=2, m=19 MiB, p=1 (OWASP) |
| 3 | Clave a partir de la contraseña | Argon2id con otra sal → KEK, sin HKDF | Usar el hash del login |
| 4 | Jerarquía de claves | KEK envuelve DEK y clave privada | Una sola clave |
| 5 | Cifrado simétrico | AES-256-GCM | ChaCha20-Poly1305 |
| 6 | Integridad | Tag AEAD, sin HMAC | AES-CBC + HMAC |
| 7 | Nonces | 96 bits aleatorios + tabla `used_nonces` (solo DEK) | Contador persistente |
| 8 | AAD | `mybrokerbank:v1:<tipo>:<usuario>:<id>` | Sin AAD |
| 9 | Firma | Ed25519 | ECDSA P-256 / RSA-PSS |
| 10 | Qué se firma | JSON canónico | Concatenar texto / pickle |
| 11 | Anti-replay | `order_id` UUID4 comprobado + `PRIMARY KEY` | Timestamp con ventana |
| 12 | Precio | Se valida contra el catálogo al ejecutar | Confiar en la firma |
| 13 | Anti-rollback de cartera | Nº de órdenes cifrado dentro de la cartera | Nada |
| 14 | Atomicidad | `db.transaction()` (BEGIN/COMMIT/ROLLBACK) | Unit of Work |
| 15 | Fallo seguro | Excepciones tipadas, nunca valores por defecto | Devolver `None` / `False` |
| 16 | Aleatoriedad | `os.urandom` | `random` |
| 17 | Librerías | `cryptography` + `argon2-cffi` | PyCryptodome, PyNaCl |
| 18 | Dinero | Céntimos enteros | `float` / `Decimal` |
| 19 | Persistencia | SQLite con consultas parametrizadas | Ficheros JSON |
| 20 | Arquitectura | Módulos planos por responsabilidad | Capas con interfaces (`Protocol`) |
| 21 | Interfaz | CLI + comando `inspect` | Interfaz gráfica |

---

## 1. Hash de contraseñas: Argon2id

| Opción | A favor | En contra |
|---|---|---|
| MD5 / SHA-1 / SHA-256 (+ sal) | Rápido | **Ese es el problema**: miles de millones de intentos por segundo en GPU |
| PBKDF2-HMAC-SHA256 | Estándar NIST, en `hashlib` | Solo consume CPU; GPU y ASIC lo paralelizan. Necesita ~600.000 iteraciones (OWASP) |
| bcrypt | 25 años de uso | Poca memoria (4 KiB) y **trunca la contraseña a 72 bytes** |
| scrypt | Consume memoria | Parámetros acoplados; superado por Argon2 |
| Argon2d | Muy resistente a GPU | Vulnerable a canal lateral (timing) |
| Argon2i | Resistente a canal lateral | Más débil frente a compromisos tiempo-memoria |
| **Argon2id** | Ganador de la Password Hashing Competition (2015), RFC 9106, primera opción de OWASP; combina i + d | Dependencia externa |

**Por qué:** un hash de contraseña debe ser **lento y caro en memoria a propósito**, para
que cada intento de fuerza bruta offline cueste al atacante lo mismo que a nosotros.

- **Código:** `crypto.hash_password`, `crypto.verify_password`.
- **Formato guardado (PHC):** `$argon2id$v=19$m=65536,t=3,p=4$<sal>$<hash>`. Los parámetros
  van dentro, así que se pueden subir sin invalidar hashes antiguos.
- **Pregunta probable:** *¿para qué sirve la sal?* Para que contraseñas iguales den hashes
  distintos y no sirvan las tablas precalculadas. No es secreta.

## 2. Parámetros de Argon2id

| Perfil | t | m | p | Fuente |
|---|---|---|---|---|
| Máxima seguridad | 1 | 2 GiB | 4 | RFC 9106, 1.ª recomendación |
| **Elegido** | 3 | 64 MiB | 4 | RFC 9106, 2.ª recomendación (memoria limitada) |
| Mínimo aceptable | 2 | 19 MiB | 1 | OWASP |

Sal de 16 B y salida de 32 B. Se usa el perfil `RFC_9106_LOW_MEMORY` de `argon2-cffi`, que
coincide exactamente con estos valores, en lugar de escribir los números a mano.

**Medida real:** unos 50 ms por hash en el equipo de desarrollo. Imperceptible para el
usuario; para un atacante, cada intento exige 64 MiB de RAM, que es lo que frena a las GPU.

**Otras decisiones:** contraseña de al menos 15 caracteres (NIST SP 800-63B-4, mínimo cuando la contraseña es el único factor) y el mismo
mensaje si el usuario no existe o si la contraseña falla.

## 3. Clave de cifrado a partir de la contraseña: KEK

| Opción | Problema / ventaja |
|---|---|
| La contraseña como clave AES | ❌ No mide 32 B, poca entropía, sin sal |
| El hash del login como clave | ❌ Está guardado en la BD: quien la robe tendría la clave |
| **Argon2id con una sal distinta (`kek_salt`) → KEK** | ✅ La KEK no se guarda nunca; se recalcula en cada login |
| Lo anterior + HKDF por propósito | Separación de dominios formal. **No se usa**: la KEK tiene un solo propósito (envolver claves). Se añadiría si hubiera más |
| Una llamada a Argon2 partida con HKDF en verificador + KEK (Bitwarden, 1Password) | Más eficiente, más difícil de explicar |

**Por qué:** separamos los dos usos de la contraseña, demostrar quién eres y desbloquear tus
claves. Lo que se guarda para el login no sirve para descifrar nada.

- **Código:** `crypto.derive_kek` (Argon2id *raw*, `hash_secret_raw`).
- **Coste:** un login calcula Argon2 dos veces (unos 100 ms en total).

## 4. Jerarquía de claves (envelope encryption)

```text
contraseña ─Argon2id(sal 1)─► password_hash   → BD (solo login)
contraseña ─Argon2id(sal 2)─► KEK             → nunca se guarda
os.urandom ─────────────────► DEK (32 B)      → BD, envuelta con la KEK (48 B)
Ed25519 ────────────────────► clave privada   → BD, envuelta con la KEK (48 B)
                        └───► clave pública   → BD, en claro
DEK ─AES-256-GCM─► cartera e historial        → BD
```

| Opción | Problema / ventaja |
|---|---|
| Cifrar los datos con la clave derivada de la contraseña | Cambiar la contraseña obliga a recifrar todo |
| **KEK envuelve una DEK aleatoria** | ✅ Cambiar la contraseña = reenvolver 64 B. La DEK tiene 256 bits de entropía real, no depende de lo buena que sea la contraseña. Patrón de AWS KMS y Google Cloud KMS |

- **Código:** `auth.register` crea y envuelve; `auth.login` desenvuelve y devuelve una
  `Session` (en `service.py`) que solo vive en memoria.
- **Pregunta probable:** *¿qué pasa si el usuario olvida la contraseña?* Sus datos son
  irrecuperables: es consecuencia directa de que la KEK salga de ella.

## 5. Cifrado simétrico: AES-256-GCM

| Opción | A favor | En contra |
|---|---|---|
| DES / 3DES / RC4 | — | ❌ Obsoletos o rotos |
| AES-ECB | — | ❌ Bloques iguales → cifrados iguales |
| AES-CBC solo | Clásico | Sin integridad: maleable, *padding oracle* |
| AES-CTR solo | Rápido | Sin integridad: se pueden cambiar bits a ciegas |
| AES-CBC + HMAC | Seguro bien hecho | Dos claves, dos pasos; fácil equivocarse en el orden o en la comparación |
| Fernet | Muy fácil | Oculta el IV y no admite AAD: **no permite demostrar la gestión de nonces** |
| **AES-256-GCM** | AEAD, NIST SP 800-38D, AES-NI, admite AAD | Reutilizar un nonce es catastrófico (§7) |
| ChaCha20-Poly1305 | AEAD, RFC 8439, rápido sin AES-NI | Mismo problema de nonce; menos "estándar NIST" |
| AES-GCM-SIV | Tolera repetir un nonce | Más nuevo; depende de la versión de OpenSSL |

**Por qué:** necesitamos confidencialidad **e** integridad; un AEAD da las dos en una sola
primitiva estándar. GCM frente a ChaCha: estándar NIST y aceleración por hardware; ChaCha
sería igual de válido.

**¿AES-128 o AES-256?** Ambas son seguras hoy. AES-256 deja margen frente a la computación
cuántica (Grover deja 128 bits efectivos) con un coste despreciable.

- **Código:** `crypto.encrypt` devuelve `(nonce, ciphertext+tag)`; `crypto.decrypt` lanza
  `DecryptionError` y nunca devuelve datos parciales.

## 6. Integridad: tag AEAD, sin HMAC

El tag de 16 B de GCM autentica ciphertext y AAD. El enunciado dice expresamente que con AEAD
no es obligatorio un HMAC.

**Pregunta probable:** *¿el tag da no repudio?* **No.** Es simétrico: cualquiera con la clave
genera un tag válido. El no repudio lo da la firma (§9).

## 7. Nonces de GCM

**Por qué importan:** dos cifrados con la misma clave y el mismo nonce revelan el XOR de los
textos en claro y permiten recuperar la clave de autenticación y **falsificar tags**
(*forbidden attack*).

| Opción | A favor | En contra |
|---|---|---|
| Fijo o basado en timestamp | — | ❌ Se repite |
| Contador | Unicidad garantizada | Hay que persistirlo sin fallos (copias de seguridad, varios procesos) |
| Aleatorio de 96 bits | Simple, sin estado | Límite de NIST: 2³² cifrados por clave (nosotros, cientos) |
| **Aleatorio + tabla `used_nonces`** | Lo anterior + **detección demostrable** | Una tabla más |

**Decisiones concretas:**

- 12 B de `os.urandom` en cada cifrado; se guardan en claro (no son secretos, solo únicos).
- Cada cifrado con la DEK registra `(dek:<user_id>, nonce)` **en la misma transacción**. Si se
  repite → `NonceReuseError` y rollback. Se **rechaza** (el usuario reintenta) en lugar de
  regenerar: más simple y un generador que repite nonces es un fallo que conviene ver.
- **La KEK no usa la tabla:** cifra exactamente dos valores, una sola vez, con una clave recién
  derivada (probabilidad de colisión 2⁻⁹⁶). El control se aplica donde hay riesgo real: la DEK,
  que cifra en cada compra y venta.

- **Código:** `db.remember_nonce`, `service._encrypt_with_dek`.
- **Test:** se simula un generador roto (`urandom` que siempre devuelve lo mismo) y se
  comprueba que la operación se aborta sin cambios.

## 8. AAD (datos asociados)

Formato: `mybrokerbank:v1:<tipo>:<usuario>:<id>` (`crypto.aad`).

| Tipo | AAD |
|---|---|
| DEK envuelta | `mybrokerbank:v1:dek:alice:` |
| Clave privada envuelta | `mybrokerbank:v1:signing-key:alice:` |
| Cartera | `mybrokerbank:v1:portfolio:alice:` |
| Orden | `mybrokerbank:v1:order:alice:<order_id>` |

**Por qué:** sin AAD, alguien con acceso a la BD puede mover un ciphertext auténtico a otro
sitio (la cartera de A en la fila de B, una orden en la fila de otra). Con AAD, el tag falla.

- **Se usa el `username`, no el `user_id`:** las claves se cifran antes de insertar al usuario,
  cuando el `user_id` aún no existe. El username es único y no cambia.
- **El username solo admite `[A-Za-z0-9_.-]`, de 3 a 32 caracteres:** al formar parte del AAD,
  no puede contener `:` (el separador) ni espacios. Así cada AAD tiene una única lectura.
- **`v1`:** permite cambiar el formato en el futuro sin ambigüedad.
- **Test estrella para la defensa:** poner la DEK cifrada en la columna de la clave privada.
  Misma KEK, mismo usuario, y aun así falla: solo lo detecta el AAD.

## 9. Firma digital: Ed25519

| Opción | A favor | En contra |
|---|---|---|
| RSA PKCS#1 v1.5 | Universal | Historial de ataques (Bleichenbacher) |
| RSA-PSS 3072 | Seguro | Claves y firmas de 384 B, generación lenta |
| ECDSA P-256 (ejemplo del PDF) | Estándar NIST | Necesita un `k` aleatorio por firma: si se repite, **se filtra la clave privada** (PS3 de Sony, 2010) |
| **Ed25519** (RFC 8032) | **Determinista**, rápido, claves de 32 B, firmas de 64 B, ~128 bits de seguridad | Menos presente en PKI antigua |
| Ed448 | ~224 bits | Innecesario |

**Por qué:** la seguridad de RSA-3072 con claves 100 veces más pequeñas, y sin el fallo clásico
de ECDSA. El PDF da ECDSA como ejemplo, pero admite algoritmos actuales equivalentes.

- **Código:** `crypto.sign`, `crypto.verify_signature` (lanza `SignatureVerificationError`;
  no devuelve `True`/`False`, así es imposible olvidarse de comprobar el resultado).
- **`service.verify_order` comprueba, en este orden:** 1) la orden es del usuario de la
  sesión; 2) la clave pública se lee de la BD; 3) la firma.
- **Pregunta probable:** *¿con qué clave pública verificáis?* Con la guardada al registrarse,
  nunca con una que venga con la orden: si no, el atacante firmaría con su clave y adjuntaría
  su propia pública.
- **Vínculo clave pública ↔ usuario (sin PKI):** la clave pública se fija en el registro y en
  cada login se comprueba que es la pareja de la clave privada desenvuelta
  (`crypto.public_key_of`). Si alguien la sustituye en la BD, el login se rechaza de inmediato.

## 10. Qué bytes se firman: JSON canónico

| Opción | Problema |
|---|---|
| `f"{user}{symbol}{qty}"` | Ambiguo: `"1"+"23"` = `"12"+"3"` |
| `pickle` | No determinista entre versiones y **ejecuta código al cargar** |
| JSON normal | Orden de claves y espacios variables |
| **JSON canónico** (claves ordenadas, sin espacios, UTF-8) | ✅ Mismos datos → mismos bytes |

Campos firmados: `order_id`, `user_id`, `side`, `symbol`, `quantity`, `unit_price_cents`,
`total_cents`, `created_at`. **Todo** va firmado, incluido el `user_id`.

- **Código:** `Order.canonical_bytes()`; `Order.from_canonical_bytes()` reconstruye la orden
  del historial y exige que los bytes sean exactamente los canónicos.

## 11. Anti-replay

| Opción | Problema |
|---|---|
| Solo la firma | Una orden válida reenviada sigue siendo válida |
| Timestamp + ventana | Se puede repetir dentro de la ventana; depende del reloj |
| **`order_id` UUID4 + comprobación explícita + `PRIMARY KEY` + transacción** | ✅ Como mucho una ejecución |

**Por qué la comprobación explícita además de la `PRIMARY KEY`:** sin ella, una venta repetida
fallaría antes por "no hay acciones suficientes" y el error no diría que es un replay. La
`PRIMARY KEY` queda como red de seguridad.

## 12. Validación del precio: la firma no basta

Un usuario legítimo puede firmar con **su propia clave** una orden de AAPL a 0,01 €: la firma
es válida. Por eso `execute_order` compara ticker y precio con el catálogo antes de ejecutar.

**Frase para la defensa:** *la firma da autenticidad, no autorización.*

## 13. Anti-rollback de la cartera

Una copia antigua de la cartera cifrada es un ciphertext **auténtico** (mismo usuario, misma
clave, mismo AAD), así que GCM la acepta. Sin defensa, un atacante con acceso a la BD guarda
la cartera cuando tiene 10.000 € y la restaura después de gastar.

**Solución:** la cartera guarda **cifrado** el número de órdenes ejecutadas. Al cargarla se
compara con las filas de `orders`; si no coincide → "posible rollback".

**Límite honesto:** restaurar una copia **completa y coherente** de la BD (o borrar la última
orden y restaurar la cartera anterior a la vez) no se puede detectar en una app local. Haría
falta un contador monótono fuera del alcance del atacante (TPM o servidor de confianza).

Relacionado: si falta la cartera, se rechaza la operación. **Nunca** se recrea con 10.000 €.

## 14. Atomicidad: `db.transaction()`

| Opción | Problema / ventaja |
|---|---|
| Unit of Work con repositorios (diseño inicial) | Más clases que explicar; si se olvidaba `commit()`, se perdían cambios sin aviso |
| **`transaction()`: BEGIN, COMMIT si todo va bien, ROLLBACK ante cualquier excepción** | ✅ 7 líneas, imposible dejar cambios a medias |

Una orden (verificación, cartera, orden cifrada, nonces) va en **una** transacción.
`Portfolio` es inmutable: `apply()` devuelve una cartera nueva y la original no cambia si
algo falla después. Los tests toman una "foto" de las tablas antes y después de cada ataque.

## 15. Fallo seguro y errores

- Jerarquía en `domain/errors.py`: `ValidationError` (entrada inválida) y `SecurityError`
  (fallo criptográfico o de autorización).
- Las funciones criptográficas **lanzan** en vez de devolver `None`/`False` (salvo
  `verify_password`, que devuelve `False` también ante un hash corrupto: ante la duda, se deniega).
- Los mensajes no revelan secretos ni qué campo del login falló.
- Datos con **formato** inválido (nonce o clave pública de longitud incorrecta, sal corrupta)
  también se tratan como manipulación: `DecryptionError` / `SignatureVerificationError`, nunca
  un error sin controlar.
- `Session` declara la DEK y la clave privada con `repr=False`: aunque se imprima la sesión (o
  aparezca en un traceback), las claves no salen en pantalla.
- La CLI distingue `Error:` de `[SEGURIDAD] Operación rechazada:`.

## 16. Aleatoriedad

`random` es Mersenne Twister: con 624 salidas de 32 bits se reconstruye su estado y se
predicen todas las siguientes. Se usa `os.urandom` (CSPRNG del sistema operativo) para sales,
nonces y DEK; `cryptography` lo usa internamente para Ed25519 y `uuid4` para los `order_id`.

## 17. Librerías

| Opción | Comentario |
|---|---|
| **`cryptography` 50.0.2** | La referencia en Python, sobre OpenSSL, auditada. AESGCM y Ed25519 |
| **`argon2-cffi` 25.1.0** | Envuelve la implementación de referencia de Argon2 |
| PyCryptodome | Válida, más de bajo nivel, más fácil de usar mal |
| PyNaCl | Excelente, pero sin AES-GCM cómodo |
| Implementación propia | ❌ Nunca |

Versiones fijadas en `requirements.txt` y `pyproject.toml`; instaladas y probadas con Python 3.13.

## 18. Dinero en céntimos enteros

`0.1 + 0.2 != 0.3` con `float`. Los céntimos enteros son exactos y se firman sin ambigüedad.
`Decimal` también sería exacto, pero los enteros son más simples. `Money` rechaza negativos,
`float` y `bool`.

## 19. Persistencia: SQLite

Incluido en Python, transacciones reales y restricciones (`UNIQUE`, `PRIMARY KEY`) que
sostienen el anti-replay y el registro de nonces. Todas las consultas son parametrizadas
(`?`), lo que evita la **inyección SQL**. Solo guarda hashes, ciphertexts, claves públicas,
firmas y nonces.

## 20. Arquitectura plana

La Fase 0 tenía capas `application/infrastructure/interfaces` con 9 interfaces (`Protocol`)
de una sola implementación cada una. Se simplificó a un módulo por responsabilidad:

| Módulo | Responsabilidad |
|---|---|
| `domain/` | Reglas de negocio puras, sin I/O |
| `crypto.py` | Primitivas: envoltorios finos sobre librerías |
| `auth.py` | Registro y login |
| `service.py` | `Session`, cartera cifrada, órdenes, historial |
| `db.py` + `schema.sql` | SQLite, transacciones, nonces |
| `cli.py` | Interfaz |

**Por qué:** menos código que defender con la misma separación de responsabilidades que pide
la rúbrica. `Session` está en `service.py` porque `auth` necesita crear la cartera inicial y
así se evita una importación circular.

## 21. Interfaz: CLI + `inspect`

El enunciado no pide interfaz gráfica y la defensa puntúa la criptografía. La CLI solo pregunta
y muestra; toda la lógica está en `auth` y `service`. `python -m mybrokerbank inspect` muestra
la BD como la vería un atacante: sirve para las capturas de la memoria y para la demo.

**`--debug`:** el enunciado recomienda mostrar en un log el algoritmo y la longitud de clave de
cada operación. Con `python -m mybrokerbank --debug`, `crypto.py` registra (con `logging`) cada
hash, derivación, cifrado, descifrado, firma y verificación, con sus longitudes de clave, nonce,
tag y firma y su resultado (OK / RECHAZADO). Nunca registra claves, contraseñas ni datos en
claro (lo comprueba un test). Sin la opción, no se muestra nada.

---

## Limitaciones conocidas (decirlas antes de que las pregunten)

- Un atacante con acceso a la **memoria del proceso** durante la sesión obtiene DEK y clave
  privada; Python no permite borrarlas de la RAM de forma fiable.
- **Rollback completo y coherente** de la BD: indetectable sin un contador externo (§13).
- **Sin recuperación de contraseña:** consecuencia de derivar la KEK de ella.
- **Enumeración de usuarios:** el registro dice "ese usuario ya existe" y el login responde
  más rápido si el usuario no existe. La mitigación (calcular un hash falso) no aporta nada
  mientras el registro lo revele.
- **Sin PKI:** la clave pública se vincula a la cuenta en el registro, sin certificados.
