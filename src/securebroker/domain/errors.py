"""Jerarquía de excepciones de la aplicación.

Los mensajes nunca deben incluir secretos (contraseñas, claves, plaintext).
"""


class SecureBrokerError(Exception):
    """Raíz de todos los errores controlados de SecureBroker."""


# --- Validación de entradas y reglas de negocio ---------------------------------


class ValidationError(SecureBrokerError):
    """Entrada inválida (cantidad, ticker, formato...)."""


class UnknownSymbolError(ValidationError):
    """El ticker no existe en el catálogo de precios ficticios."""


class InsufficientFundsError(ValidationError):
    """El saldo no cubre el importe de la compra."""


class InsufficientPositionError(ValidationError):
    """No hay suficientes títulos para la venta."""


class UserAlreadyExistsError(ValidationError):
    """Ya existe un usuario con ese nombre."""


# --- Seguridad: siempre provocan fallo seguro (sin cambios de estado) ------------


class SecurityError(SecureBrokerError):
    """Fallo de una verificación criptográfica o de autorización."""


class AuthenticationError(SecurityError):
    """Credenciales incorrectas. Mensaje genérico: no revela qué campo falló."""


class DecryptionError(SecurityError):
    """El tag AEAD no verifica: clave, nonce, AAD o ciphertext incorrectos."""


class SignatureVerificationError(SecurityError):
    """La firma de una orden no es válida para la clave pública del usuario."""


class ReplayError(SecurityError):
    """Se intentó procesar de nuevo un ``order_id`` ya ejecutado."""


class NonceReuseError(SecurityError):
    """Se detectó la reutilización de un nonce con la misma clave."""
