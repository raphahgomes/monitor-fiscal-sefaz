"""
Serviços de comunicação com a SEFAZ — DistribuicaoDFe e Manifestação do Destinatário.

Resiliência e Multi-Tenancy:
  - Certificado PFX lido do banco criptografado (AES-256) ou fallback de caminho em disco
  - XML parsing seguro via defusedxml (fiscal.parsers)
  - Retry com backoff exponencial + jitter em falhas de rede/timeout
  - Proteção automática contra Consumo Indevido (cStat 656 -> cooldown de 65 min)
  - Isolamento estrito por Organização em eventos, CC-es e documentos
"""

import base64
import contextlib
import gzip
import hashlib
import io
import logging
import os
import random
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import timedelta
from xml.sax.saxutils import escape

import defusedxml.ElementTree as dET
import pytz
import requests
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, pkcs12
from django.utils import timezone

from core.encryption import decrypt_bytes
from .parsers import parse_xml_documento, strip_namespaces

logger = logging.getLogger('fiscal')

MAX_GZIP_UNCOMPRESSED_BYTES = 25 * 1024 * 1024


def safe_gunzip(compressed: bytes, max_bytes: int = MAX_GZIP_UNCOMPRESSED_BYTES) -> bytes:
    """Descomprime GZip limitando o tamanho máximo em RAM (proteção contra GZip bomb)."""
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
        data = gz.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f'Payload GZip excede o limite máximo de {max_bytes} bytes.')
    return data

SEFAZ_URLS = {
    1: 'https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx',
    2: 'https://hom1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx',
}

SEFAZ_EVENTO_URLS = {
    1: 'https://www.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx',
    2: 'https://hom1.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx',
}

EVENTO_CIENCIA = '210210'
EVENTO_CONFIRMACAO = '210200'
EVENTO_DESCONHECIMENTO = '210220'
EVENTO_NAO_REALIZADA = '210240'

DESCRICAO_EVENTO = {
    EVENTO_CIENCIA: 'Ciencia da Operacao',
    EVENTO_CONFIRMACAO: 'Confirmacao da Operacao',
    EVENTO_DESCONHECIMENTO: 'Desconhecimento da Operacao',
    EVENTO_NAO_REALIZADA: 'Operacao nao Realizada',
}

STATUS_POR_EVENTO = {
    EVENTO_CIENCIA: 'ciencia',
    EVENTO_CONFIRMACAO: 'confirmada',
    EVENTO_DESCONHECIMENTO: 'desconhecida',
    EVENTO_NAO_REALIZADA: 'nao_realizada',
}


def obter_pfx_bytes(config) -> bytes:
    """Retorna os bytes do certificado PFX a partir do banco criptografado ou caminho em disco."""
    if getattr(config, 'certificado_pfx_criptografado', ''):
        return decrypt_bytes(config.certificado_pfx_criptografado)

    caminho = getattr(config, 'caminho_certificado', '') or ''
    if caminho and os.path.exists(caminho):
        with open(caminho, 'rb') as f:
            return f.read()

    raise FileNotFoundError('Certificado PFX não encontrado para esta configuração fiscal.')


@contextlib.contextmanager
def pfx_to_pem(config_or_path, senha: str = ''):
    """
    Context manager que converte um certificado PFX para PEM temporário seguro.
    Aceita uma instância de ConfiguracaoFiscal ou (caminho_pfx, senha).
    """
    if isinstance(config_or_path, str):
        if not os.path.exists(config_or_path):
            raise FileNotFoundError(f'Certificado PFX não encontrado: {config_or_path}')
        with open(config_or_path, 'rb') as f:
            pfx_data = f.read()
        senha_efetiva = senha
    else:
        pfx_data = obter_pfx_bytes(config_or_path)
        senha_efetiva = senha or getattr(config_or_path, 'senha_certificado', '') or ''

    senha_bytes = senha_efetiva.encode('utf-8') if isinstance(senha_efetiva, str) else senha_efetiva
    private_key, certificate, chain = pkcs12.load_key_and_certificates(pfx_data, senha_bytes)

    if not private_key or not certificate:
        raise ValueError('Certificado PFX inválido ou sem chave privada')

    fd, temp_pem = tempfile.mkstemp(suffix='.pem')
    try:
        try:
            os.chmod(temp_pem, 0o600)
        except Exception:
            pass
        with os.fdopen(fd, 'wb') as f:
            f.write(
                private_key.private_bytes(
                    encoding=Encoding.PEM,
                    format=PrivateFormat.PKCS8,
                    encryption_algorithm=NoEncryption(),
                )
            )
            f.write(certificate.public_bytes(Encoding.PEM))
            if chain:
                for ca in chain:
                    f.write(ca.public_bytes(Encoding.PEM))

        yield temp_pem
    finally:
        if os.path.exists(temp_pem):
            os.remove(temp_pem)


def _assinar_evento_nfe(evento_xml_str: str, pfx_data: bytes, senha) -> str:
    """Assina digitalmente um XML de evento NF-e com XMLDSig RSA-SHA1 + C14N."""
    NFE_NS = 'http://www.portalfiscal.inf.br/nfe'
    DSIG_NS = 'http://www.w3.org/2000/09/xmldsig#'

    senha_bytes = senha.encode('utf-8') if isinstance(senha, str) else senha
    private_key, certificate, _ = pkcs12.load_key_and_certificates(pfx_data, senha_bytes)
    cert_b64 = base64.b64encode(certificate.public_bytes(Encoding.DER)).decode()

    ET.register_namespace('', NFE_NS)
    ET.register_namespace('ds', DSIG_NS)
    evento_root = dET.fromstring(evento_xml_str)
    inf_evento = evento_root.find(f'{{{NFE_NS}}}infEvento')
    if inf_evento is None:
        raise ValueError('Elemento <infEvento> não encontrado no XML do evento')
    inf_id = inf_evento.get('Id', '')
    if not inf_id:
        raise ValueError('Atributo Id de <infEvento> não encontrado')

    inf_str = ET.tostring(inf_evento, encoding='unicode', short_empty_elements=False)
    if f'xmlns="{NFE_NS}"' not in inf_str and 'xmlns=' not in inf_str:
        inf_str = inf_str.replace('<infEvento', f'<infEvento xmlns="{NFE_NS}"', 1)

    canonical_inf = ET.canonicalize(inf_str, with_comments=False)
    digest_b64 = base64.b64encode(
        hashlib.sha1(canonical_inf.encode('utf-8'), usedforsecurity=False).digest()
    ).decode()

    signed_info_xml = (
        f'<SignedInfo xmlns="{DSIG_NS}">'
        '<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315">'
        '</CanonicalizationMethod>'
        '<SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1">'
        '</SignatureMethod>'
        f'<Reference URI="#{inf_id}">'
        '<Transforms>'
        '<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature">'
        '</Transform>'
        '<Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315">'
        '</Transform>'
        '</Transforms>'
        '<DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1">'
        '</DigestMethod>'
        f'<DigestValue>{digest_b64}</DigestValue>'
        '</Reference>'
        '</SignedInfo>'
    )

    canonical_si = ET.canonicalize(signed_info_xml, with_comments=False)
    sig_bytes = private_key.sign(
        canonical_si.encode('utf-8'),
        asym_padding.PKCS1v15(),
        crypto_hashes.SHA1(),
    )
    sig_b64 = base64.b64encode(sig_bytes).decode()

    si_inner = signed_info_xml.replace(f' xmlns="{DSIG_NS}"', '')
    signature_xml = (
        f'<Signature xmlns="{DSIG_NS}">'
        f'{si_inner}'
        f'<SignatureValue>{sig_b64}</SignatureValue>'
        '<KeyInfo>'
        '<X509Data>'
        f'<X509Certificate>{cert_b64}</X509Certificate>'
        '</X509Data>'
        '</KeyInfo>'
        '</Signature>'
    )

    idx = evento_xml_str.rfind('</evento>')
    if idx < 0:
        raise ValueError('Tag </evento> não encontrada no XML')
    return evento_xml_str[:idx] + signature_xml + '</evento>'


def montar_soap_dist_dfe(cnpj: str, uf_codigo: str, ult_nsu: str, ambiente: int) -> str:
    return f'''<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                 xmlns:xsd="http://www.w3.org/2001/XMLSchema"
                 xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe">
      <nfeDadosMsg>
        <distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">
          <tpAmb>{ambiente}</tpAmb>
          <cUFAutor>{uf_codigo}</cUFAutor>
          <CNPJ>{cnpj}</CNPJ>
          <distNSU>
            <ultNSU>{ult_nsu.zfill(15)}</ultNSU>
          </distNSU>
        </distDFeInt>
      </nfeDadosMsg>
    </nfeDistDFeInteresse>
  </soap12:Body>
</soap12:Envelope>'''


def montar_soap_consulta_chave(cnpj: str, uf_codigo: str, chave: str, ambiente: int) -> str:
    return f'''<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                 xmlns:xsd="http://www.w3.org/2001/XMLSchema"
                 xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe">
      <nfeDadosMsg>
        <distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">
          <tpAmb>{ambiente}</tpAmb>
          <cUFAutor>{uf_codigo}</cUFAutor>
          <CNPJ>{cnpj}</CNPJ>
          <consChNFe>
            <chNFe>{chave}</chNFe>
          </consChNFe>
        </distDFeInt>
      </nfeDadosMsg>
    </nfeDistDFeInteresse>
  </soap12:Body>
</soap12:Envelope>'''


def enviar_soap_sefaz(
    soap_xml: str,
    url: str,
    cert_path: str,
    timeout=(10, 45),
    soapaction: str = '',
    soap_version: int = 12,
    max_retries: int = 3,
    retry_delay: float = 1.5,
):
    """Envia requisição SOAP com mTLS, timeouts obrigatórios e backoff exponencial com jitter."""
    if soap_version == 11:
        headers = {
            'Content-Type': 'text/xml; charset=utf-8',
            'SOAPAction': f'"{soapaction}"',
        }
    else:
        content_type = 'application/soap+xml; charset=utf-8'
        if soapaction:
            content_type += f'; action="{soapaction}"'
        headers = {'Content-Type': content_type}

    for tentativa in range(1, max_retries + 1):
        try:
            response = requests.post(
                url,
                data=soap_xml.encode('utf-8'),
                headers=headers,
                cert=cert_path,
                timeout=timeout,
                verify=True,
            )
            if not response.ok:
                logger.error(f'SEFAZ HTTP {response.status_code} ({url}): {response.text[:1500]}')
                response.raise_for_status()
            return response.content
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
            if tentativa >= max_retries:
                logger.error(f'Falha SEFAZ após {max_retries} tentativas ({url}): {exc}')
                raise
            espera = retry_delay * (2 ** (tentativa - 1)) + random.uniform(0.0, 0.5)
            logger.warning(f'Retry SEFAZ {tentativa}/{max_retries} em {espera:.2f}s ({url}): {exc}')
            time.sleep(espera)


def _herdar_papel_cce(organizacao_id: int, chave_original: str, fallback_papel: str) -> str:
    """Determina o papel_empresa de uma CC-e estritamente dentro da mesma Organização."""
    from .models import DocumentoFiscalEntrada

    if chave_original and organizacao_id:
        doc_orig = (
            DocumentoFiscalEntrada.objects.filter(
                organizacao_id=organizacao_id,
                chave_acesso=chave_original,
            )
            .values_list('papel_empresa', flat=True)
            .first()
        )
        if doc_orig:
            return doc_orig

    if chave_original and len(chave_original) >= 22:
        modelo = chave_original[20:22]
        if modelo == '57':
            return 'emitente'
        if modelo == '55':
            return 'transportador'

    return fallback_papel or 'destinatario'


def consultar_dfe(config, correlation_id: str = ''):
    """Consulta a SEFAZ (DistribuicaoDFe) para uma ConfiguracaoFiscal."""
    from .models import LogConsultaSefaz

    if config.bloqueado_ate and config.bloqueado_ate > timezone.now():
        msg = f'Aguardando cooldown (cStat 656) até {config.bloqueado_ate:%d/%m %H:%M}.'
        LogConsultaSefaz.objects.create(
            organizacao=config.organizacao,
            configuracao=config,
            tipo_consulta='dfe',
            correlation_id=correlation_id,
            nsu_inicial=config.ult_nsu,
            codigo_retorno='656',
            mensagem_retorno=msg,
            sucesso=False,
        )
        return None, False

    url = SEFAZ_URLS.get(config.ambiente)
    soap = montar_soap_dist_dfe(config.cnpj, config.uf_codigo, config.ult_nsu, config.ambiente)
    log = LogConsultaSefaz(
        organizacao=config.organizacao,
        configuracao=config,
        tipo_consulta='dfe',
        correlation_id=correlation_id,
        nsu_inicial=config.ult_nsu,
    )

    try:
        with pfx_to_pem(config) as cert:
            xml_response = enviar_soap_sefaz(soap, url, cert)
        log.sucesso = True
        log.save()
        return xml_response, True
    except FileNotFoundError as exc:
        log.mensagem_retorno = f'Certificado não encontrado: {exc}'
        log.save()
        logger.error(f'[{correlation_id}] Certificado não encontrado ({config.cnpj}): {exc}')
        return None, False
    except requests.exceptions.RequestException as exc:
        log.mensagem_retorno = f'Erro de comunicação: {exc}'
        log.save()
        logger.error(f'[{correlation_id}] Erro de comunicação SEFAZ ({config.cnpj}): {exc}')
        return None, False
    except Exception as exc:
        log.mensagem_retorno = f'Erro inesperado: {exc}'
        log.save()
        logger.error(f'[{correlation_id}] Erro inesperado SEFAZ ({config.cnpj}): {exc}', exc_info=True)
        return None, False


def processar_retorno_dfe(xml_response: bytes, config, correlation_id: str = ''):
    """Processa lote retornado por `DistribuicaoDFe` com isolamento por Organização."""
    from .accounting_export import salvar_xml_organizado
    from .models import DocumentoFiscalEntrada, LogConsultaSefaz

    root = strip_namespaces(xml_response)
    ret = root.find('.//retDistDFeInt') or root

    cStat = (ret.findtext('.//cStat') or '').strip()
    xMotivo = (ret.findtext('.//xMotivo') or '').strip()
    ult_nsu_ret = (ret.findtext('.//ultNSU') or '').strip()
    max_nsu_ret = (ret.findtext('.//maxNSU') or '').strip()

    log = (
        LogConsultaSefaz.objects.filter(configuracao=config, tipo_consulta='dfe')
        .order_by('-data_consulta')
        .first()
    )
    if log:
        log.codigo_retorno = cStat
        log.mensagem_retorno = xMotivo
        log.max_nsu = max_nsu_ret
        log.nsu_final = ult_nsu_ret

    # 656 = Consumo Indevido -> aplicar cooldown obrigatório de 65 minutos
    if cStat == '656':
        import re as _re
        config.bloqueado_ate = timezone.now() + timedelta(minutes=65)
        update_fields = ['bloqueado_ate', 'ultima_consulta']
        tem_docs_dfe = DocumentoFiscalEntrada.objects.filter(configuracao=config).exclude(tipo_documento='nfse').exists()
        nsu_atual_int = int(_re.sub(r'\D', '', config.ult_nsu or '0') or 0)
        if ult_nsu_ret and (tem_docs_dfe or nsu_atual_int > 0):
            config.ult_nsu = ult_nsu_ret
            update_fields.append('ult_nsu')
        config.ultima_consulta = timezone.now()
        config.save(update_fields=update_fields)
        if log:
            log.sucesso = False
            log.save()
        logger.warning(f'[{correlation_id}] cStat 656 para CNPJ {config.cnpj}. Cooldown aplicado até {config.bloqueado_ate}.')
        return 0

    if cStat not in ('138',):
        logger.info(f'[{correlation_id}] SEFAZ cStat={cStat} ({config.cnpj}): {xMotivo}')
        if log:
            log.save()
        if ult_nsu_ret and cStat == '137':
            config.ult_nsu = ult_nsu_ret
            config.ultima_consulta = timezone.now()
            config.bloqueado_ate = None
            config.save(update_fields=['ult_nsu', 'ultima_consulta', 'bloqueado_ate'])
        return 0

    lote = ret.find('.//loteDistDFeInt')
    if lote is None:
        if log:
            log.save()
        return 0

    docs_criados = 0

    for doc_zip in lote.findall('docZip'):
        nsu = (doc_zip.get('NSU') or '').strip()
        schema = (doc_zip.get('schema') or '').strip()
        if not doc_zip.text:
            continue

        try:
            raw_xml = safe_gunzip(base64.b64decode(doc_zip.text))
            dados, erro = parse_xml_documento(raw_xml, config.cnpj, schema_hint=schema)
            if erro or not dados:
                logger.warning(f'[{correlation_id}] Falha ao parsear doc NSU {nsu}: {erro}')
                continue

            acao_evento = dados.get('acao_evento')
            if acao_evento == 'cancelamento':
                chave_ref = dados.get('chave_referencia', '')
                if chave_ref:
                    DocumentoFiscalEntrada.objects.filter(
                        organizacao=config.organizacao,
                        chave_acesso=chave_ref,
                    ).update(situacao='cancelada')
                continue

            if acao_evento == 'outro_evento':
                continue

            chave = dados.get('chave_acesso', '')
            if not chave or (acao_evento != 'cce' and len(chave) < 20):
                continue

            defaults = {
                'configuracao': config,
                'nsu': nsu,
                'tipo_documento': dados['tipo_documento'],
                'emitente_cnpj': dados.get('emitente_cnpj', ''),
                'emitente_nome': dados.get('emitente_nome', ''),
                'emitente_ie': dados.get('emitente_ie', ''),
                'destinatario_cnpj': dados.get('destinatario_cnpj', ''),
                'destinatario_nome': dados.get('destinatario_nome', ''),
                'numero_nf': dados.get('numero_nf', ''),
                'serie': dados.get('serie', ''),
                'data_emissao': dados.get('data_emissao'),
                'valor_total': dados.get('valor_total'),
                'natureza_operacao': dados.get('natureza_operacao', '')[:255],
                'situacao': dados.get('situacao', 'autorizada'),
                'protocolo_autorizacao': dados.get('protocolo_autorizacao', ''),
                'modal_transporte': dados.get('modal_transporte', ''),
                'uf_origem': dados.get('uf_origem', ''),
                'municipio_origem': dados.get('municipio_origem', ''),
                'uf_destino': dados.get('uf_destino', ''),
                'municipio_destino': dados.get('municipio_destino', ''),
                'schema_tipo': schema,
                'chave_referencia': dados.get('chave_referencia', ''),
                'texto_correcao': dados.get('texto_correcao', ''),
                'origem': 'cce' if acao_evento == 'cce' else 'sefaz',
            }

            if acao_evento == 'cce':
                defaults['papel_empresa'] = _herdar_papel_cce(
                    config.organizacao_id,
                    dados.get('chave_referencia', ''),
                    dados.get('papel_empresa', 'destinatario'),
                )
                defaults['xml_completo'] = dados.get('xml_completo', '')
            elif dados.get('is_resumo'):
                existing = DocumentoFiscalEntrada.objects.filter(
                    organizacao=config.organizacao,
                    chave_acesso=chave,
                ).first()
                if not existing:
                    defaults['papel_empresa'] = dados.get('papel_empresa', 'destinatario')
                defaults['xml_resumo'] = dados.get('xml_resumo', '')
            else:
                defaults['papel_empresa'] = dados.get('papel_empresa', 'destinatario')
                defaults['xml_completo'] = dados.get('xml_completo', '')

            obj, created = DocumentoFiscalEntrada.objects.update_or_create(
                organizacao=config.organizacao,
                chave_acesso=chave,
                defaults=defaults,
            )
            if obj.xml_completo:
                salvar_xml_organizado(obj)
            if created:
                docs_criados += 1

        except Exception as exc:
            logger.error(f'[{correlation_id}] Erro ao processar doc NSU {nsu}: {exc}', exc_info=True)
            continue

    if ult_nsu_ret:
        config.ult_nsu = ult_nsu_ret
    if max_nsu_ret:
        config.max_nsu = max_nsu_ret
    config.ultima_consulta = timezone.now()
    config.bloqueado_ate = None
    config.save(update_fields=['ult_nsu', 'max_nsu', 'ultima_consulta', 'bloqueado_ate'])

    if log:
        log.nsu_final = ult_nsu_ret
        log.documentos_encontrados = docs_criados
        log.sucesso = True
        log.save()

    logger.info(f'[{correlation_id}] DistribuicaoDFe ({config.cnpj}): {docs_criados} novos docs (NSU: {config.ult_nsu})')
    return docs_criados


def montar_soap_evento_manifestacao(
    cnpj: str,
    chave_acesso: str,
    tipo_evento: str,
    sequencia: int = 1,
    justificativa: str = '',
    ambiente: int = 1,
    pfx_data: bytes = None,
    senha: str = '',
) -> str:
    NFE_NS = 'http://www.portalfiscal.inf.br/nfe'
    orgao = '91'
    ver_evento = '1.00'
    desc_evento = DESCRICAO_EVENTO.get(tipo_evento, '')

    tz_br = pytz.timezone('America/Sao_Paulo')
    dt_evento = timezone.now().astimezone(tz_br) - timedelta(minutes=2)
    dh_evento = dt_evento.strftime('%Y-%m-%dT%H:%M:%S') + dt_evento.strftime('%z')[:3] + ':' + dt_evento.strftime('%z')[3:]
    id_evento = f'ID{tipo_evento}{chave_acesso}{str(sequencia).zfill(2)}'

    just_limpa = ' '.join((justificativa or '').split())[:255]
    det_evento_inner = f'<descEvento>{desc_evento}</descEvento>'
    if tipo_evento == EVENTO_NAO_REALIZADA:
        if just_limpa:
            det_evento_inner += f'<xJust>{escape(just_limpa)}</xJust>'
    elif tipo_evento == EVENTO_DESCONHECIMENTO and len(just_limpa) >= 15:
        det_evento_inner += f'<xJust>{escape(just_limpa)}</xJust>'

    evento_xml = (
        f'<evento xmlns="{NFE_NS}" versao="{ver_evento}">'
        f'<infEvento Id="{id_evento}">'
        f'<cOrgao>{orgao}</cOrgao>'
        f'<tpAmb>{ambiente}</tpAmb>'
        f'<CNPJ>{cnpj}</CNPJ>'
        f'<chNFe>{chave_acesso}</chNFe>'
        f'<dhEvento>{dh_evento}</dhEvento>'
        f'<tpEvento>{tipo_evento}</tpEvento>'
        f'<nSeqEvento>{sequencia}</nSeqEvento>'
        f'<verEvento>{ver_evento}</verEvento>'
        f'<detEvento versao="{ver_evento}">{det_evento_inner}</detEvento>'
        '</infEvento>'
        '</evento>'
    )

    if pfx_data is not None:
        evento_xml = _assinar_evento_nfe(evento_xml, pfx_data, senha)

    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        ' xmlns:xsd="http://www.w3.org/2001/XMLSchema"'
        ' xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">'
        '<soap12:Header/>'
        '<soap12:Body>'
        '<nfeDadosMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4">'
        f'<envEvento xmlns="{NFE_NS}" versao="{ver_evento}">'
        '<idLote>1</idLote>'
        f'{evento_xml}'
        '</envEvento>'
        '</nfeDadosMsg>'
        '</soap12:Body>'
        '</soap12:Envelope>'
    )


def enviar_manifestacao(config, documento, tipo_evento: str, justificativa: str = '', correlation_id: str = ''):
    """Envia manifestação do destinatário para a SEFAZ e atualiza o documento."""
    from .models import LogConsultaSefaz

    url = SEFAZ_EVENTO_URLS.get(config.ambiente)
    try:
        pfx_data = obter_pfx_bytes(config)
    except FileNotFoundError:
        return False, 'Certificado PFX não encontrado para esta empresa.'

    soap = montar_soap_evento_manifestacao(
        cnpj=config.cnpj,
        chave_acesso=documento.chave_acesso,
        tipo_evento=tipo_evento,
        justificativa=justificativa,
        ambiente=config.ambiente,
        pfx_data=pfx_data,
        senha=config.senha_certificado,
    )

    try:
        soapaction = 'http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4/nfeRecepcaoEventoNF'
        with pfx_to_pem(config) as cert:
            xml_response = enviar_soap_sefaz(soap, url, cert, soap_version=12, soapaction=soapaction)

        root = strip_namespaces(xml_response)
        inf_evento = root.find('.//infEvento')
        if inf_evento is not None:
            cStat = inf_evento.findtext('cStat') or ''
            xMotivo = inf_evento.findtext('xMotivo') or ''
        else:
            cStat = root.findtext('.//cStat') or ''
            xMotivo = root.findtext('.//xMotivo') or ''

        sucesso = cStat in ('135', '136', '573')
        LogConsultaSefaz.objects.create(
            organizacao=config.organizacao,
            configuracao=config,
            tipo_consulta='manifestacao',
            correlation_id=correlation_id,
            codigo_retorno=cStat,
            mensagem_retorno=xMotivo,
            documentos_encontrados=1 if sucesso else 0,
            sucesso=sucesso,
        )

        if sucesso:
            novo_status = STATUS_POR_EVENTO.get(tipo_evento, documento.status_manifestacao)
            documento.status_manifestacao = novo_status
            documento.data_manifestacao = timezone.now()
            if justificativa:
                documento.justificativa = justificativa
            documento.save(update_fields=['status_manifestacao', 'data_manifestacao', 'justificativa'])
            return True, f'{xMotivo} (cStat: {cStat})'

        return False, f'{xMotivo} (cStat: {cStat})'

    except requests.HTTPError as exc:
        resp = exc.response
        body = resp.content if resp is not None else b''
        if body:
            try:
                err_root = strip_namespaces(body)
                cStat = err_root.findtext('.//cStat') or ''
                xMotivo = err_root.findtext('.//xMotivo') or ''
                if cStat and xMotivo:
                    return False, f'{xMotivo} (cStat: {cStat})'
                fault_text = err_root.findtext('.//Text') or err_root.findtext('.//Reason') or ''
                if fault_text:
                    return False, f'SEFAZ rejeitou: {fault_text[:200]}'
            except Exception:
                pass
        status_code = resp.status_code if resp is not None else '???'
        logger.error(f'[{correlation_id}] SEFAZ HTTP {status_code} ao manifestar', exc_info=True)
        return False, f'SEFAZ HTTP {status_code}: verifique os logs.'
    except Exception as exc:
        logger.error(f'[{correlation_id}] Erro ao enviar manifestação: {exc}', exc_info=True)
        return False, str(exc)


def download_nfe_completa(config, chave_acesso: str):
    """Baixa o XML completo via DistribuicaoDFe (consulta por chave)."""
    url = SEFAZ_URLS.get(config.ambiente)
    soap = montar_soap_consulta_chave(config.cnpj, config.uf_codigo, chave_acesso, config.ambiente)

    try:
        with pfx_to_pem(config) as cert:
            xml_response = enviar_soap_sefaz(soap, url, cert)

        root = strip_namespaces(xml_response)
        cStat = root.findtext('.//cStat') or ''
        xMotivo = root.findtext('.//xMotivo') or ''

        if cStat not in ('138',):
            return None, f'{xMotivo} (cStat: {cStat})'

        lote = root.find('.//loteDistDFeInt')
        if lote is not None:
            for doc_zip in lote.findall('docZip'):
                if doc_zip.text:
                    raw_xml = gzip.decompress(base64.b64decode(doc_zip.text))
                    return raw_xml, 'XML baixado com sucesso'

        return None, 'Nenhum documento no retorno'
    except Exception as exc:
        logger.error(f'Erro ao baixar NF-e {chave_acesso}: {exc}', exc_info=True)
        return None, str(exc)


def processar_xml_upload(xml_content: bytes, cnpj_empresa: str = ''):
    """Wrapper compatível para parsing de XMLs importados manualmente ou via URL."""
    return parse_xml_documento(xml_content, cnpj_empresa=cnpj_empresa)
