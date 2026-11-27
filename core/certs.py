"""
Inspeção e validação em memória de certificados digitais A1 (.pfx / .p12).

Extrai metadados ICP-Brasil (CNPJ, Razão Social, Titular, Emissor, Validade)
sem persistir o arquivo temporariamente em disco.
"""

import re
from datetime import datetime, timezone as dt_timezone

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID, NameOID


class CertificadoInvalidoError(ValueError):
    """Erro levantado quando o arquivo PFX/P12 ou sua senha são inválidos."""


def _extrair_atributos_nome(name: x509.Name, oid) -> str:
    attrs = name.get_attributes_for_oid(oid)
    if attrs:
        return str(attrs[0].value).strip()
    return ''


def _extrair_cnpj_icp_brasil(cert: x509.Certificate) -> str:
    """
    Tenta localizar o CNPJ do titular do certificado A1 seguindo padrões ICP-Brasil:
      1. Sufixo `:14digitos` no CommonName (ex: `EMPRESA LTDA:12345678000199`)
      2. Extensão SubjectAlternativeName -> OtherName OID 2.16.76.1.3.3 (CNPJ PJ)
      3. Qualquer sequência de 14 dígitos nos atributos do Subject
    """
    cn = _extrair_atributos_nome(cert.subject, NameOID.COMMON_NAME)
    if cn:
        m_cn = re.search(r':(\d{14})\b', cn)
        if m_cn:
            return m_cn.group(1)

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        for name in san:
            if isinstance(name, x509.OtherName) and name.type_id.dotted_string == '2.16.76.1.3.3':
                raw_text = name.value.decode('latin-1', errors='ignore')
                m_oid = re.search(r'(\d{14})', raw_text)
                if m_oid:
                    return m_oid.group(1)
    except x509.ExtensionNotFound:
        pass
    except Exception:
        pass

    for attr in cert.subject:
        val = str(attr.value or '')
        digits = re.sub(r'\D', '', val)
        if len(digits) == 14:
            return digits
        m_any = re.search(r'(\d{14})', val)
        if m_any:
            return m_any.group(1)

    return ''


def inspecionar_certificado_pfx(pfx_bytes: bytes, senha: str) -> dict:
    """
    Valida e extrai metadados de um certificado PFX/P12 em memória.

    Returns:
        dict com cnpj, razao_social, titular, emissor, serial_number,
        valido_de, valido_ate, expirado, dias_para_vencer.
    """
    if not pfx_bytes:
        raise CertificadoInvalidoError('Arquivo de certificado vazio.')

    senha_bytes = senha.encode('utf-8') if isinstance(senha, str) else (senha or b'')

    try:
        private_key, certificate, _chain = pkcs12.load_key_and_certificates(pfx_bytes, senha_bytes)
    except Exception as exc:
        raise CertificadoInvalidoError(
            'Não foi possível abrir o certificado PFX/P12. Verifique se o arquivo e a senha estão corretos.'
        ) from exc

    if private_key is None or certificate is None:
        raise CertificadoInvalidoError('O arquivo PFX/P12 não contém chave privada e certificado válidos.')

    valido_de = getattr(certificate, 'not_valid_before_utc', None)
    if valido_de is None:
        valido_de = certificate.not_valid_before.replace(tzinfo=dt_timezone.utc)

    valido_ate = getattr(certificate, 'not_valid_after_utc', None)
    if valido_ate is None:
        valido_ate = certificate.not_valid_after.replace(tzinfo=dt_timezone.utc)

    agora = datetime.now(dt_timezone.utc)
    expirado = agora > valido_ate
    dias_para_vencer = (valido_ate - agora).days

    cn = _extrair_atributos_nome(certificate.subject, NameOID.COMMON_NAME)
    org_subject = _extrair_atributos_nome(certificate.subject, NameOID.ORGANIZATION_NAME)
    emissor = (
        _extrair_atributos_nome(certificate.issuer, NameOID.COMMON_NAME)
        or _extrair_atributos_nome(certificate.issuer, NameOID.ORGANIZATION_NAME)
    )

    cnpj = _extrair_cnpj_icp_brasil(certificate)
    razao_social = re.sub(r':\d{11,14}$', '', cn).strip() if cn else org_subject

    return {
        'cnpj': cnpj,
        'razao_social': razao_social or org_subject or cn,
        'titular': cn,
        'emissor': emissor,
        'serial_number': format(certificate.serial_number, 'X'),
        'valido_de': valido_de,
        'valido_ate': valido_ate,
        'expirado': expirado,
        'dias_para_vencer': dias_para_vencer,
    }
