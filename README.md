# MyBrokerSecure

Bróker de inversión **simulado** y local (práctica final de Criptografía y Seguridad
Informática, UC3M). Sin dinero real, sin cotizaciones en directo y sin APIs externas.

- Autenticación: **Argon2id**
- Cifrado autenticado de cartera e historial: **AES-256-GCM**
- Firma de órdenes: **Ed25519**

> Estado: MVP funcional (registro, login, cartera cifrada, compra/venta firmadas,
> historial, anti-replay y CLI). Guion de la demo en [docs/DEMO.md](docs/DEMO.md).

## Requisitos

- Python 3.12 o superior

## Instalación

```bash
python -m venv .venv
# Windows (PowerShell):  .venv\Scripts\Activate.ps1
# macOS / Linux:         source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
```

## Uso

```bash
python -m securebroker           # aplicación interactiva (registro, login, comprar, vender...)
python -m securebroker --debug   # igual, mostrando algoritmo y longitudes de cada operación
python -m securebroker prices    # lista los precios ficticios
python -m securebroker inspect   # muestra la BD tal como la vería un atacante
```

La base de datos se crea en `data/securebroker.db` (ignorada por git). Puede cambiarse
con la variable de entorno `SECUREBROKER_DB`.

## Calidad

```bash
pytest           # tests
ruff check .     # linter
ruff format .    # formateo
```

## Estructura

```text
src/securebroker/
├── domain/      # Reglas de negocio puras (Money, Order, Portfolio, errores)
├── crypto.py    # Argon2id, AES-256-GCM, Ed25519
├── auth.py      # Registro e inicio de sesión
├── service.py   # Cartera cifrada, órdenes firmadas, historial
├── db.py        # SQLite: conexión, esquema, transacciones
├── schema.sql
├── cli.py       # Menú de consola
└── config.py    # Parámetros NO secretos
tests/
├── unit/        # Sin I/O
└── integration/ # SQLite en memoria
docs/            # Arquitectura, diseño de seguridad, guion de demo
```

Ver [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) y
[docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md). El porqué de cada decisión, con
alternativas, está en [docs/DECISIONES.md](docs/DECISIONES.md).

## Limitaciones

Demo académica local: no protege frente a un sistema operativo comprometido ni a un
atacante con acceso a la memoria del proceso. No hay recuperación de contraseña.
