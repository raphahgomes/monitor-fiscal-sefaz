"""
Serviços de consulta de NFS-e Nacional via portal www.nfse.gov.br e API Sefin Nacional.

Integração completa via certificado A1 (mTLS):
  - Autenticação mTLS em https://certificado.nfse.gov.br/EmissorNacional/Certificado
  - Verificação segura do cookie ASP.NET_SessionId
  - Busca por intervalo com particionamento mensal (permite puxar ano inteiro ex: 2026)
  - Download do XML oficial SPED via Sefin Nacional (https://sefin.nfse.gov.br/sefinnacional/nfse/{chave})
  - Tentativa de download oficial do DANFSe em PDF quando disponível
  - Fallback para extração HTML segura em /Notas/Visualizar/Index/{chave}
  - Isolamento por Organização e auto-organização de XMLs contábeis
"""

import base64
import gzip
import logging
import re
from calendar import monthrange
from datetime import date, datetime, timedelta
from decimal import Decimal

import requests
from django.utils import timezone

from .parsers import parse_xml_documento
from .services import pfx_to_pem, safe_gunzip

logger = logging.getLogger('fiscal')

NFSE_PORTAL_BASE = 'https://www.nfse.gov.br/EmissorNacional'
NFSE_CERT_BASE = 'https://certificado.nfse.gov.br/EmissorNacional'
SEFIN_NFSE_API_BASE = 'https://sefin.nfse.gov.br/sefinnacional'


def criar_sessao_portal(config) -> requests.Session | None:
    """Autentica no portal NFS-e Nacional usando o certificado A1 da configuração."""
    try:
        with pfx_to_pem(config) as cert:
            session = requests.Session()
            session.cert = cert
            session.verify = True
            session.headers.update({
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            })

            r = session.get(
                f'{NFSE_CERT_BASE}/Certificado',
                timeout=(10, 30),
                allow_redirects=True,
            )

            has_session_cookie = any(c.name == 'ASP.NET_SessionId' for c in session.cookies)
            if 'Dashboard' in r.url or 'dashboard' in r.url or has_session_cookie:
                session.cert = None
                logger.info(f'NFS-e Portal ({config.cnpj}): autenticado com sucesso.')
                return session

            logger.error(f'NFS-e Portal ({config.cnpj}): autenticação falhou. URL: {r.url}')
            return None
    except Exception as exc:
        logger.error(f'NFS-e Portal ({config.cnpj}): erro ao autenticar: {exc}', exc_info=True)
        return None


def _dividir_em_meses(data_inicio: date, data_fim: date) -> list[tuple[date, date]]:
    """Quebra períodos maiores que ~1 mês em fatias mensais para evitar truncamento no Portal NFS-e."""
    if (data_fim - data_inicio).days <= 45:
        return [(data_inicio, data_fim)]

    fatias: list[tuple[date, date]] = []
    cursor = data_inicio
    while cursor <= data_fim:
        ultimo_dia = monthrange(cursor.year, cursor.month)[1]
        fim_mes = min(date(cursor.year, cursor.month, ultimo_dia), data_fim)
        fatias.append((cursor, fim_mes))
        cursor = fim_mes + timedelta(days=1)
    return fatias


def buscar_chaves_recebidas(session: requests.Session, data_inicio: date, data_fim: date) -> list[str]:
    """Busca as chaves das NFS-e recebidas com paginação (pg=1..20)."""
    chaves_todas: list[str] = []
    pagina = 1

    while True:
        params = {
            'executar': '1',
            'busca': '',
            'datainicio': data_inicio.strftime('%d/%m/%Y'),
            'datafim': data_fim.strftime('%d/%m/%Y'),
            'pg': str(pagina),
        }
        try:
            r = session.get(
                f'{NFSE_PORTAL_BASE}/Notas/Recebidas',
                params=params,
                timeout=(10, 30),
            )
            r.raise_for_status()

            chaves = re.findall(r'/Notas/(?:Download/(?:NFSe|DANFSe)|Visualizar/Index)/([A-Za-z0-9]+)', r.text)
            if not chaves:
                break

            chaves_novas = [c for c in chaves if c not in chaves_todas]
            if not chaves_novas:
                break

            chaves_todas.extend(chaves_novas)

            if f'pg={pagina + 1}' not in r.text and 'próxima' not in r.text.lower() and 'proxima' not in r.text.lower():
                break

            pagina += 1
            if pagina > 20:
                break
        except Exception as exc:
            logger.error(f'NFS-e Portal: erro na página {pagina} ({data_inicio}..{data_fim}): {exc}')
            break

    return list(dict.fromkeys(chaves_todas))


def baixar_xml_nfse_sefin(
    cert: str,
    chave_portal: str,
    sefin_session: requests.Session | None = None,
) -> str | None:
    """Baixa o XML oficial SPED via API Sefin Nacional (retorna JSON com nfseXmlGZipB64)."""
    chave_limpa = re.sub(r'^NFS', '', (chave_portal or '').strip())
    if not chave_limpa:
        return None
    url = f'{SEFIN_NFSE_API_BASE}/nfse/{chave_limpa}'
    try:
        http_client = sefin_session or requests
        r = http_client.get(url, cert=cert, verify=True, timeout=(10, 30))
        if not r.ok:
            return None
        payload = r.json()
        b64_gz = payload.get('nfseXmlGZipB64') or ''
        if not b64_gz:
            return None
        xml_bytes = safe_gunzip(base64.b64decode(b64_gz))
        xml_str = xml_bytes.decode('utf-8', errors='ignore')
        if '<infNFSe' in xml_str or '<?xml' in xml_str:
            return xml_str
        return None
    except Exception as exc:
        logger.debug(f'Sefin Nacional XML falhou para {chave_limpa[:20]}: {exc}')
        return None


def baixar_xml_nfse(session: requests.Session, chave: str) -> str | None:
    url = f'{NFSE_PORTAL_BASE}/Notas/Download/NFSe/{chave}'
    try:
        r = session.get(url, timeout=(10, 30))
        r.raise_for_status()
        if r.text and ('<infNFSe' in r.text or '<?xml' in r.text):
            return r.text
        return None
    except Exception:
        return None


def baixar_danfse_pdf_nfse(config, chave_acesso: str) -> tuple[bytes | None, str]:
    """Tenta baixar o PDF oficial (DANFSe) diretamente do Portal Nacional da NFS-e via mTLS."""
    if not config or not config.tem_certificado:
        return None, 'Cadastre o certificado digital A1 para autenticar no Portal Nacional da NFS-e.'

    chave_portal = re.sub(r'^NFS', '', (chave_acesso or '').strip())
    if not chave_portal:
        return None, 'Chave da NFS-e não informada.'

    session = criar_sessao_portal(config)
    if not session:
        return None, 'Não foi possível autenticar no Portal Nacional da NFS-e com o certificado A1.'

    endpoints = [
        f'{NFSE_PORTAL_BASE}/Notas/Download/DANFSe/{chave_portal}',
        f'{NFSE_PORTAL_BASE}/Notas/Download/PDF/{chave_portal}',
    ]
    try:
        for url in endpoints:
            try:
                r = session.get(url, timeout=(10, 30), allow_redirects=True)
                if r.ok and r.content and r.content.startswith(b'%PDF'):
                    return r.content, ''
            except Exception as exc:
                logger.warning(f'NFS-e Portal PDF tentativa falhou ({url}): {exc}')
        return None, 'O Portal Nacional da NFS-e não liberou download direto do PDF nesta nota (somente XML oficial / visualização).'
    finally:
        session.close()


def extrair_dados_vis_html(session: requests.Session, chave_portal: str, html_override: str | None = None) -> dict | None:
    """Fallback HTML quando o download direto do XML não retornar conteúdo válido."""
    url_vis = f'{NFSE_PORTAL_BASE}/Notas/Visualizar/Index/{chave_portal}'
    try:
        if html_override is None:
            r = session.get(url_vis, timeout=(10, 30))
            r.raise_for_status()
            html_text = r.text
        else:
            html_text = html_override

        def extract_field(label_regex: str) -> str:
            pattern = (
                rf'<span>\s*{label_regex}\s*</span>\s*</label>\s*'
                rf'(?:<div[^>]*>\s*(?:<span[^>]*input-group-addon[^>]*>[^<]*</span>\s*)?)?'
                rf'<span[^>]*class="[^"]*texto[^"]*"[^>]*>(.*?)</span>'
            )
            m = re.search(pattern, html_text, re.IGNORECASE)
            if m:
                val = re.sub(r'<[^>]+>', ' ', m.group(1)).strip()
                return ' '.join(val.split())
            return ''

        chave_bd = f'NFS{chave_portal}' if not chave_portal.startswith('NFS') else chave_portal
        nome_emitente = extract_field(r'Raz[aã]o Social')
        cnpj_emitente = re.sub(r'\D', '', extract_field(r'CNPJ'))
        numero = extract_field(r'N[uú]mero')
        serie = extract_field(r'S[eé]rie')
        descricao = extract_field(r'Descri[cç][aã]o do servi[cç]o')

        data_emissao = None
        for dt_label in (r'Data de emiss[aã]o', r'Data de gera[cç][aã]o', r'Data de compet[eê]ncia'):
            dt_str = extract_field(dt_label)
            if not dt_str:
                continue
            m_dt = re.search(r'(\d{2}/\d{2}/\d{4})', dt_str)
            m_tm = re.search(r'(\d{2}:\d{2}:\d{2})', dt_str)
            if m_dt:
                d_part = m_dt.group(1)
                t_part = m_tm.group(1) if m_tm else '00:00:00'
                try:
                    dt_naive = datetime.strptime(f'{d_part} {t_part}', '%d/%m/%Y %H:%M:%S')
                    data_emissao = timezone.make_aware(dt_naive)
                    break
                except Exception:
                    pass

        v_str = (
            extract_field(r'Valor do Servi[cç]o')
            or extract_field(r'Pre[cç]o do Servi[cç]o')
            or extract_field(r'Pre[cç]o\s+Servi[cç]o')
            or extract_field(r'Valor\s+Total')
            or extract_field(r'Base de C[aá]lculo')
        )
        valor = None
        if v_str:
            v_clean = v_str.replace('R$', '').replace('.', '').replace(',', '.').strip()
            try:
                valor = Decimal(v_clean)
            except Exception:
                pass

        if not cnpj_emitente and not numero:
            return None

        return {
            'chave_acesso': chave_bd,
            'emitente_cnpj': cnpj_emitente,
            'emitente_nome': nome_emitente,
            'valor_total': valor,
            'numero_nf': numero,
            'serie': serie,
            'data_emissao': data_emissao,
            'natureza_operacao': descricao,
            'html_text': html_text,
        }
    except Exception as exc:
        logger.error(f'NFS-e Portal: erro fallback HTML {chave_portal[:20]}: {exc}')
        return None


def consultar_e_processar_nfse(
    config,
    dias_retroativos: int = 30,
    data_inicio: date | None = None,
    data_fim: date | None = None,
    correlation_id: str = '',
) -> int:
    """Consulta o portal NFS-e Nacional e a API Sefin Nacional (XML completo) para salvar/enriquecer notas."""
    from .accounting_export import salvar_xml_organizado
    from .models import DocumentoFiscalEntrada, LogConsultaSefaz

    hoje = date.today()
    dt_fim = data_fim or hoje
    dt_inicio = data_inicio or (dt_fim - timedelta(days=dias_retroativos))

    session = criar_sessao_portal(config)
    if not session:
        LogConsultaSefaz.objects.create(
            organizacao=config.organizacao,
            configuracao=config,
            tipo_consulta='nfse',
            correlation_id=correlation_id,
            mensagem_retorno='Falha na autenticação mTLS com o Portal NFS-e Nacional.',
            sucesso=False,
        )
        return 0

    try:
        chaves: list[str] = []
        for f_ini, f_fim in _dividir_em_meses(dt_inicio, dt_fim):
            chaves_fatia = buscar_chaves_recebidas(session, f_ini, f_fim)
            for c in chaves_fatia:
                if c not in chaves:
                    chaves.append(c)

        if not chaves:
            config.ultima_consulta_nfse = timezone.now()
            config.save(update_fields=['ultima_consulta_nfse'])
            LogConsultaSefaz.objects.create(
                organizacao=config.organizacao,
                configuracao=config,
                tipo_consulta='nfse',
                correlation_id=correlation_id,
                mensagem_retorno=f'Nenhuma NFS-e encontrada ({dt_inicio:%d/%m/%Y} a {dt_fim:%d/%m/%Y}).',
                documentos_encontrados=0,
                sucesso=True,
            )
            return 0

        docs_processados = 0
        cnpj_limpo = re.sub(r'\D', '', config.cnpj or '')

        with pfx_to_pem(config) as cert, requests.Session() as sefin_session:
            sefin_session.cert = cert
            sefin_session.verify = True
            for chave_portal in chaves:
                chave_bd = f'NFS{chave_portal}' if not chave_portal.startswith('NFS') else chave_portal
                doc_existente = DocumentoFiscalEntrada.objects.filter(
                    organizacao=config.organizacao,
                    chave_acesso=chave_bd,
                ).first()
                if (
                    doc_existente
                    and doc_existente.xml_completo
                    and doc_existente.data_emissao is not None
                    and doc_existente.valor_total is not None
                ):
                    continue

                xml_str = (
                    baixar_xml_nfse_sefin(cert, chave_portal, sefin_session=sefin_session)
                    or baixar_xml_nfse(session, chave_portal)
                )
                dados = None
                if xml_str:
                    dados, _ = parse_xml_documento(xml_str, cnpj_limpo)
                    if dados and not dados.get('chave_acesso'):
                        dados['chave_acesso'] = chave_bd

                if not dados:
                    dados = extrair_dados_vis_html(session, chave_portal)

                if not dados or not dados.get('chave_acesso'):
                    continue

                papel = 'emitente' if dados.get('emitente_cnpj') == cnpj_limpo else 'destinatario'

                obj, created = DocumentoFiscalEntrada.objects.update_or_create(
                    organizacao=config.organizacao,
                    chave_acesso=dados['chave_acesso'],
                    defaults={
                        'configuracao': config,
                        'tipo_documento': 'nfse',
                        'papel_empresa': papel,
                        'emitente_cnpj': dados.get('emitente_cnpj', ''),
                        'emitente_nome': dados.get('emitente_nome', ''),
                        'numero_nf': dados.get('numero_nf', ''),
                        'serie': dados.get('serie', ''),
                        'data_emissao': dados.get('data_emissao'),
                        'valor_total': dados.get('valor_total'),
                        'natureza_operacao': (dados.get('natureza_operacao') or '')[:255],
                        'xml_completo': xml_str or '',
                        'xml_resumo': dados.get('html_text', '') if not xml_str else '',
                        'origem': 'sefaz',
                    },
                )
                if obj.xml_completo:
                    salvar_xml_organizado(obj)
                if created or xml_str:
                    docs_processados += 1

        config.ultima_consulta_nfse = timezone.now()
        config.save(update_fields=['ultima_consulta_nfse'])

        LogConsultaSefaz.objects.create(
            organizacao=config.organizacao,
            configuracao=config,
            tipo_consulta='nfse',
            correlation_id=correlation_id,
            mensagem_retorno=f'Período {dt_inicio:%d/%m/%Y} a {dt_fim:%d/%m/%Y}',
            documentos_encontrados=docs_processados,
            sucesso=True,
        )
        return docs_processados

    except Exception as exc:
        logger.error(f'[{correlation_id}] NFS-e Nacional erro ({config.cnpj}): {exc}', exc_info=True)
        return 0
    finally:
        session.close()
