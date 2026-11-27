"""
Módulo de Criptografia para Dados Sensíveis — AES-256 (Fernet / MultiFernet).

Implementa criptografia em repouso para senhas e binários de certificados
digitais A1 (.pfx/.p12), com suporte a rotação de chaves sem downtime.
"""

import base64
import logging
import os
import sys

from django.conf import settings
from django.db import models

logger = logging.getLogger(__name__)

_fernet_cache: tuple[str, object] | None = None


def _is_dev_or_test() -> bool:
    return bool(
        getattr(settings, 'DEBUG', False)
        or getattr(settings, 'TESTING', False)
        or 'test' in sys.argv
    )


def get_fernet():
    """
    Retorna instância Fernet (ou MultiFernet para rotação de chaves sem downtime).
    Suporta múltiplas chaves separadas por vírgula em ENCRYPTION_KEY:
    a primeira chave criptografa novos dados e todas descriptografam dados existentes.
    """
    global _fernet_cache

    try:
        from cryptography.fernet import Fernet, MultiFernet
    except ImportError:
        if not _is_dev_or_test():
            raise RuntimeError("Pacote 'cryptography' ausente em produção.")
        logger.warning("Cryptography não instalado. Dados funcionarão sem cifra.")
        return None

    key = getattr(settings, 'ENCRYPTION_KEY', None) or os.environ.get('ENCRYPTION_KEY')

    if not key:
        if not _is_dev_or_test():
            raise RuntimeError("ENCRYPTION_KEY não configurada em produção.")
        secret = getattr(settings, 'SECRET_KEY', 'dev-fallback-secret-key-32-chars!!')
        key = base64.urlsafe_b64encode(secret.encode('utf-8')[:32].ljust(32, b'0')).decode('ascii')

    key_str = key.decode('utf-8', errors='ignore') if isinstance(key, bytes) else str(key)

    if _fernet_cache is not None and _fernet_cache[0] == key_str:
        return _fernet_cache[1]

    raw_keys = [k.strip() for k in key_str.split(',') if k.strip()]
    if not raw_keys:
        if not _is_dev_or_test():
            raise RuntimeError("ENCRYPTION_KEY vazia em produção.")
        return None

    try:
        if len(raw_keys) > 1:
            instance = MultiFernet([Fernet(k.encode('utf-8')) for k in raw_keys])
        else:
            instance = Fernet(raw_keys[0].encode('utf-8'))
    except Exception as e:
        logger.error(f"Erro ao inicializar Fernet: {e}")
        if not _is_dev_or_test():
            raise RuntimeError(f"ENCRYPTION_KEY inválida em produção: {e}") from e
        return None

    _fernet_cache = (key_str, instance)
    return instance


def encrypt_value(value: str) -> str:
    """Criptografa um valor string com AES-256."""
    if not value:
        return value

    fernet = get_fernet()
    if not fernet:
        if not _is_dev_or_test():
            raise RuntimeError("Fernet indisponível: recusa gravar dado sensível em texto plano.")
        return value

    try:
        return fernet.encrypt(value.encode('utf-8')).decode('ascii')
    except Exception as e:
        logger.error(f"Erro ao criptografar valor: {e}")
        if not _is_dev_or_test():
            raise RuntimeError(f"Falha ao criptografar dado sensível: {e}") from e
        return value


def decrypt_value(value: str) -> str:
    """Descriptografa um valor string AES-256 (tolerante a valores legados em texto plano)."""
    if not value:
        return value

    fernet = get_fernet()
    if not fernet:
        return value

    try:
        return fernet.decrypt(value.encode('utf-8')).decode('utf-8')
    except Exception as e:
        logger.debug(f"Valor não criptografado ou chave incompatível: {e}")
        return value


def encrypt_bytes(data: bytes) -> str:
    """Criptografa conteúdo binário (ex: arquivo .pfx) para armazenamento seguro em texto."""
    if not data:
        return ''

    fernet = get_fernet()
    if not fernet:
        if not _is_dev_or_test():
            raise RuntimeError("Fernet indisponível para cifrar binário.")
        return 'b64:' + base64.b64encode(data).decode('ascii')

    return fernet.encrypt(data).decode('ascii')


def decrypt_bytes(token: str) -> bytes:
    """Descriptografa conteúdo binário armazenado por encrypt_bytes."""
    if not token:
        return b''

    if token.startswith('b64:'):
        return base64.b64decode(token[4:].encode('ascii'))

    fernet = get_fernet()
    if not fernet:
        raise RuntimeError("Fernet indisponível para decifrar binário.")

    return fernet.decrypt(token.encode('ascii'))


def generate_encryption_key() -> str:
    """Gera uma nova chave Fernet válida."""
    from cryptography.fernet import Fernet
    return Fernet.generate_key().decode('ascii')


class EncryptedCharField(models.CharField):
    """Campo CharField criptografado com AES-256 (Fernet / MultiFernet)."""

    description = "Campo de texto criptografado (AES-256)"

    def __init__(self, *args, **kwargs):
        original_max = kwargs.get('max_length', 255)
        kwargs['max_length'] = max(500, original_max * 2 + 120)
        super().__init__(*args, **kwargs)
        self._original_max_length = original_max

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        if hasattr(self, '_original_max_length'):
            kwargs['max_length'] = self._original_max_length
        return name, path, args, kwargs

    def from_db_value(self, value, expression, connection):
        if value is None:
            return value
        return decrypt_value(value)

    def get_prep_value(self, value):
        if value is None:
            return value
        if hasattr(self, '_original_max_length') and len(str(value)) > self._original_max_length:
            raise ValueError(
                f"Valor excede tamanho máximo de {self._original_max_length} caracteres"
            )
        return encrypt_value(str(value))

    def to_python(self, value):
        if value is None:
            return value
        if isinstance(value, str):
            return decrypt_value(value)
        return value


class EncryptedTextField(models.TextField):
    """Campo TextField criptografado com AES-256."""

    description = "Campo de texto longo criptografado (AES-256)"

    def from_db_value(self, value, expression, connection):
        if value is None:
            return value
        return decrypt_value(value)

    def get_prep_value(self, value):
        if value is None:
            return value
        return encrypt_value(str(value))

    def to_python(self, value):
        if value is None:
            return value
        if isinstance(value, str):
            return decrypt_value(value)
        return value
