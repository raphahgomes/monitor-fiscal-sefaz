"""
Parsers XML seguros (defusedxml) e sanitização XML 1.0 consolidados.

Suporta os principais schemas fiscais eletrônicos brasileiros:
  - NF-e (mod 55) e Resumo (resNFe)
  - NFC-e (mod 65)
  - CT-e (mod 57) e CT-e OS (mod 67), incluindo Complementar (tpCTe=1) e Substituição (tpCTe=3)
  - MDF-e (mod 58)
  - Eventos de Cancelamento (110111 / 110112) para NF-e, CT-e e MDF-e
  - Cartas de Correção Eletrônica (CC-e, evento 110110) para NF-e (xCorrecao) e CT-e (infCorrecao)
  - NFS-e Nacional (SPED — sped.fazenda.gov.br/nfse)
  - NFS-e ABRASF (CompNfse / InfNfse)
  - NFS-e Municipal (Fiorilli / ISS.net / NOTA_FISCAL)
"""

import re
from datetime import datetime
from decimal import Decimal
from io import BytesIO

import defusedxml.ElementTree as dET
from django.utils import timezone

# Caracteres estritamente proibidos no padrão W3C XML 1.0 (mantém \t, \n, \r)
_XML_INVALID_CHARS_RE = re.compile(
    r'[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]'
)
# Ampersands não escapados (& solto vira &amp;)
_UNESCAPED_AMP_RE = re.compile(r'&(?!(?:amp|lt|gt|apos|quot|#\d+|#x[0-9a-fA-F]+);)')

_MODAL_MAP = {
    '01': 'Rodoviário',
    '02': 'Aéreo',
    '03': 'Aquaviário',
    '04': 'Ferroviário',
    '05': 'Dutoviário',
    '06': 'Multimodal',
}


def decode_xml_bytes(xml_content: bytes | str) -> str:
    """Decodifica bytes XML testando UTF-8, ISO-8859-1 e CP1252."""
    if isinstance(xml_content, str):
        return xml_content
    for encoding in ('utf-8', 'utf-8-sig', 'iso-8859-1', 'cp1252'):
        try:
            return xml_content.decode(encoding)
        except UnicodeDecodeError:
            continue
    return xml_content.decode('utf-8', errors='ignore')


def sanitizar_xml_content(raw: bytes | str) -> str:
    """
    Remove BOM, caracteres de controle inválidos em XML 1.0 e repara '&' não escapados.
    """
    content = decode_xml_bytes(raw)
    if not content:
        return ''
    if content.startswith('\ufeff'):
        content = content[1:]
    idx = content.find('<')
    if idx > 0:
        content = content[idx:]
    content = _XML_INVALID_CHARS_RE.sub('', content)
    return _UNESCAPED_AMP_RE.sub('&amp;', content)


def strip_namespaces(xml_content: bytes | str):
    """Parseia XML com defusedxml (anti-XXE) removendo namespaces para XPath simples."""
    sanitized = sanitizar_xml_content(xml_content)
    it = dET.iterparse(BytesIO(sanitized.encode('utf-8')))
    for _, el in it:
        _, _, el.tag = el.tag.rpartition('}')
    return it.root


def _parse_decimal(val_str: str | None) -> Decimal | None:
    if not val_str or not str(val_str).strip():
        return None
    raw = str(val_str).strip()
    if ',' in raw and '.' in raw:
        raw = raw.replace('.', '').replace(',', '.')
    elif ',' in raw:
        raw = raw.replace(',', '.')
    try:
        return Decimal(raw)
    except Exception:
        return None


def _parse_datetime(data_str: str | None):
    if not data_str or not str(data_str).strip():
        return None
    txt = str(data_str).strip()
    try:
        dt = datetime.fromisoformat(txt.replace('T', ' ')[:19])
        if timezone.is_naive(dt):
            return timezone.make_aware(dt)
        return dt
    except Exception:
        try:
            dt = datetime.strptime(txt[:10], '%Y-%m-%d')
            return timezone.make_aware(dt)
        except Exception:
            return None


def detectar_papel_empresa(doc_root, cnpj_empresa: str) -> str:
    """
    Detecta o papel da empresa (destinatario, emitente, transportador, terceiro) no XML.
    """
    cnpj = re.sub(r'\D', '', cnpj_empresa or '')
    if not cnpj:
        return 'destinatario'

    # NF-e / CT-e / MDF-e padrão
    cnpj_emit = re.sub(r'\D', '', doc_root.findtext('.//emit/CNPJ') or '')
    if cnpj_emit == cnpj:
        return 'emitente'

    # NFS-e Municipal (NOTA_FISCAL)
    nota_fiscal = doc_root.find('.//NOTA_FISCAL')
    if nota_fiscal is not None:
        cliente_cnpj = re.sub(r'\D', '', nota_fiscal.findtext('ClienteCNPJCPF') or '')
        timbre4 = nota_fiscal.findtext('TimbreContribuinteLinha4') or ''
        m = re.search(r'(\d{2})\.?(\d{3})\.?(\d{3})/?(\d{4})-?(\d{2})', timbre4)
        prest_cnpj = ''.join(m.groups()) if m else ''
        if prest_cnpj == cnpj:
            return 'emitente'
        if cliente_cnpj == cnpj:
            return 'destinatario'
        return 'terceiro'

    # NFS-e SPED Nacional
    if doc_root.find('.//infNFSe') is not None:
        prest = re.sub(r'\D', '', doc_root.findtext('.//emit/CNPJ') or doc_root.findtext('.//prest/CNPJ') or '')
        toma = re.sub(r'\D', '', doc_root.findtext('.//toma/CNPJ') or '')
        if prest == cnpj:
            return 'emitente'
        if toma == cnpj:
            return 'destinatario'
        return 'terceiro'

    # NFS-e ABRASF
    if doc_root.find('.//InfNfse') is not None or doc_root.find('.//CompNfse') is not None:
        prest = re.sub(r'\D', '', doc_root.findtext('.//PrestadorServico/IdentificacaoPrestador/Cnpj') or '')
        toma = re.sub(r'\D', '', doc_root.findtext('.//TomadorServico/IdentificacaoTomador/CpfCnpj/Cnpj') or '')
        if prest == cnpj:
            return 'emitente'
        if toma == cnpj:
            return 'destinatario'

    cnpj_dest = re.sub(r'\D', '', doc_root.findtext('.//dest/CNPJ') or '')
    if cnpj_dest == cnpj:
        return 'destinatario'

    cnpj_transp = re.sub(r'\D', '', doc_root.findtext('.//transporta/CNPJ') or '')
    if cnpj_transp == cnpj:
        return 'transportador'

    cnpj_toma = re.sub(
        r'\D',
        '',
        doc_root.findtext('.//toma/CNPJ')
        or doc_root.findtext('.//toma3/CNPJ')
        or doc_root.findtext('.//toma4/CNPJ')
        or '',
    )
    if cnpj_toma == cnpj:
        return 'destinatario'

    for tag in ('.//rem/CNPJ', './/exped/CNPJ', './/receb/CNPJ'):
        if re.sub(r'\D', '', doc_root.findtext(tag) or '') == cnpj:
            return 'terceiro'

    for elem in doc_root.iter('CNPJ'):
        if re.sub(r'\D', '', elem.text or '') == cnpj:
            return 'terceiro'

    return 'destinatario'


def _extrair_chave_cte(doc_root) -> str:
    """
    Extrai a chave do CT-e priorizando `protCTe/infProt/chCTe` e `infCte/@Id`.
    Evita colisão em CT-e Complementar (`tpCTe=1`) onde `infCteComp/chCTe` traz a chave original.
    """
    chave_prot = (doc_root.findtext('.//protCTe/infProt/chCTe') or '').strip()
    if chave_prot:
        return chave_prot

    inf_cte = doc_root.find('.//infCte')
    if inf_cte is not None:
        id_attr = (inf_cte.get('Id') or '').strip()
        if id_attr.startswith('CTe') and len(id_attr) >= 47:
            return id_attr[3:]

    return (doc_root.findtext('.//chCTe') or '').strip()


def _extrair_chave_nfe(doc_root) -> str:
    chave_prot = (doc_root.findtext('.//protNFe/infProt/chNFe') or '').strip()
    if chave_prot:
        return chave_prot

    inf_nfe = doc_root.find('.//infNFe')
    if inf_nfe is not None:
        id_attr = (inf_nfe.get('Id') or '').strip()
        if id_attr.startswith('NFe') and len(id_attr) >= 47:
            return id_attr[3:]

    return (doc_root.findtext('.//chNFe') or '').strip()


def _extrair_chave_mdfe(doc_root) -> str:
    chave_prot = (doc_root.findtext('.//protMDFe/infProt/chMDFe') or '').strip()
    if chave_prot:
        return chave_prot

    inf_mdfe = doc_root.find('.//infMDFe')
    if inf_mdfe is not None:
        id_attr = (inf_mdfe.get('Id') or '').strip()
        if id_attr.startswith('MDFe') and len(id_attr) >= 48:
            return id_attr[4:]

    return (doc_root.findtext('.//chMDFe') or '').strip()


def _extrair_texto_cce_cte(doc_root) -> str:
    """Monta descrição legível de CC-e de CT-e a partir de `<infCorrecao>` ou `<xCorrecao>`."""
    partes = []
    for corr in doc_root.findall('.//infCorrecao'):
        grupo = (corr.findtext('grupoAlterado') or '').strip()
        campo = (corr.findtext('campoAlterado') or '').strip()
        valor = (corr.findtext('valorAlterado') or '').strip()
        if campo or valor:
            prefix = f'{grupo}.' if grupo else ''
            partes.append(f'{prefix}{campo}: {valor}')
    if partes:
        return ' | '.join(partes)
    return (doc_root.findtext('.//xCorrecao') or '').strip()


def parse_xml_documento(
    xml_content: bytes | str,
    cnpj_empresa: str = '',
    schema_hint: str = '',
) -> tuple[dict | None, str | None]:
    """
    Parseia qualquer XML fiscal suportado e retorna `(dict_dados, erro)`.

    Para eventos (`resEvento` / `procEvento*`), `dict_dados['acao_evento']` indica:
      - `'cancelamento'` (eventos 110111 / 110112)
      - `'cce'` (evento 110110 — retorna também campos completos para persistir como CC-e)
      - `'outro_evento'` (outros eventos informativos)
    """
    try:
        xml_limpo = sanitizar_xml_content(xml_content)
        root = strip_namespaces(xml_limpo)
    except Exception as e:
        return None, f'XML inválido: {e}'

    root_tag = (root.tag or '').lower()
    schema_lower = (schema_hint or '').lower()

    # 1. Detectar eventos primeiro (para não confundir com NFe/CTe pelo chNFe/chCTe interno)
    is_evento = (
        'procevento' in schema_lower
        or 'resevento' in schema_lower
        or 'procevento' in root_tag
        or 'resevento' in root_tag
        or 'evento' == root_tag
        or (root.find('.//tpEvento') is not None and root.find('.//infEvento') is not None)
    )

    if is_evento:
        chave_ref = (
            root.findtext('.//chNFe')
            or root.findtext('.//chCTe')
            or root.findtext('.//chMDFe')
            or ''
        ).strip()
        tp_evento = (root.findtext('.//tpEvento') or '').strip()
        dh_evento = root.findtext('.//dhEvento') or root.findtext('.//dhRegEvento') or ''
        seq = (root.findtext('.//nSeqEvento') or '1').strip()
        cnpj_ev = re.sub(r'\D', '', root.findtext('.//CNPJ') or '')
        protocolo = (root.findtext('.//retEvento/infEvento/nProt') or root.findtext('.//nProt') or '').strip()

        if tp_evento in ('110111', '110112'):
            return {
                'tipo_documento': 'evento',
                'acao_evento': 'cancelamento',
                'tp_evento': tp_evento,
                'chave_referencia': chave_ref,
                'chave_acesso': chave_ref,
                'protocolo_autorizacao': protocolo,
                'xml_completo': xml_limpo,
                'schema_tipo': schema_hint,
            }, None

        if tp_evento == '110110':
            x_correcao = _extrair_texto_cce_cte(root)
            return {
                'tipo_documento': 'cce',
                'acao_evento': 'cce',
                'tp_evento': tp_evento,
                'chave_referencia': chave_ref,
                'chave_acesso': f'{chave_ref}CCe{seq.zfill(2)}' if chave_ref else '',
                'emitente_cnpj': cnpj_ev,
                'emitente_nome': '',
                'data_emissao': _parse_datetime(dh_evento),
                'texto_correcao': x_correcao,
                'protocolo_autorizacao': protocolo,
                'xml_completo': xml_limpo,
                'schema_tipo': schema_hint,
                'papel_empresa': detectar_papel_empresa(root, cnpj_empresa),
                'is_resumo': False,
            }, None

        return {
            'tipo_documento': 'evento',
            'acao_evento': 'outro_evento',
            'tp_evento': tp_evento,
            'chave_referencia': chave_ref,
            'chave_acesso': chave_ref,
            'xml_completo': xml_limpo,
            'schema_tipo': schema_hint,
        }, None

    # 2. Detectar tipo principal pelo schema ou tags
    tipo_doc = 'nfe'
    is_resumo = False

    if 'resnfe' in schema_lower or root_tag == 'resnfe':
        tipo_doc = 'resumo'
        is_resumo = True
    elif 'rescte' in schema_lower or root_tag == 'rescte':
        tipo_doc = 'resumo'
        is_resumo = True
    elif 'proccte' in schema_lower or 'cteproc' in schema_lower or 'cte' in root_tag or root.find('.//infCte') is not None:
        tipo_doc = 'cte'
    elif 'procmdfe' in schema_lower or 'mdfeproc' in schema_lower or 'mdfe' in root_tag or root.find('.//infMDFe') is not None:
        tipo_doc = 'mdfe'
    elif (
        'nfse' in schema_lower
        or 'dps' in schema_lower
        or 'nfse' in root_tag
        or root_tag == 'tbnfd'
        or root.find('.//infNFSe') is not None
        or root.find('.//CompNfse') is not None
        or root.find('.//InfNfse') is not None
        or root.find('.//NOTA_FISCAL') is not None
    ):
        tipo_doc = 'nfse'
    elif 'procnfe' in schema_lower or 'nfeproc' in schema_lower or 'nfe' in root_tag or root.find('.//infNFe') is not None:
        tipo_doc = 'nfe'

    dados = {
        'tipo_documento': tipo_doc,
        'acao_evento': None,
        'is_resumo': is_resumo,
        'xml_completo': '' if is_resumo else xml_limpo,
        'xml_resumo': xml_limpo if is_resumo else '',
        'schema_tipo': schema_hint,
        'situacao': 'autorizada',
    }

    # 3. Extração por categoria
    if is_resumo:
        chave = (root.findtext('.//chNFe') or root.findtext('.//chCTe') or '').strip()
        is_cte_res = bool(root.findtext('.//chCTe')) or (len(chave) >= 22 and chave[20:22] == '57')
        if len(chave) >= 22 and chave[20:22] == '65':
            dados['tipo_documento'] = 'nfce'
        elif is_cte_res:
            dados['tipo_documento'] = 'cte'
        else:
            dados['tipo_documento'] = 'nfe'

        numero_nf = (root.findtext('.//nNF') or root.findtext('.//nCT') or '').strip()
        serie = (root.findtext('.//serie') or '').strip()
        if not numero_nf and len(chave) >= 44 and chave[:44].isdigit():
            numero_nf = chave[25:34].lstrip('0')
            if not serie:
                serie = chave[22:25].lstrip('0') or '1'

        c_sit = (root.findtext('.//cSitNFe') or root.findtext('.//cSitCTe') or '').strip()
        if c_sit == '2':
            dados['situacao'] = 'denegada'
        elif c_sit == '3':
            dados['situacao'] = 'cancelada'

        dados.update({
            'chave_acesso': chave,
            'emitente_cnpj': re.sub(r'\D', '', root.findtext('.//CNPJ') or ''),
            'emitente_nome': (root.findtext('.//xNome') or '').strip(),
            'emitente_ie': (root.findtext('.//IE') or '').strip(),
            'numero_nf': numero_nf,
            'serie': serie,
            'data_emissao': _parse_datetime(root.findtext('.//dhEmi') or root.findtext('.//dhRecbto')),
            'valor_total': _parse_decimal(root.findtext('.//vNF') or root.findtext('.//vTPrest')),
            'natureza_operacao': (root.findtext('.//xNome') or '').strip()[:255],
            'protocolo_autorizacao': (root.findtext('.//nProt') or '').strip(),
            'papel_empresa': detectar_papel_empresa(root, cnpj_empresa),
        })
        return dados, None

    if tipo_doc == 'nfse':
        nota_fiscal = root.find('.//NOTA_FISCAL')
        if nota_fiscal is not None:
            timbre4 = nota_fiscal.findtext('TimbreContribuinteLinha4') or ''
            m_cnpj = re.search(r'(\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2})', timbre4)
            cnpj_prest = re.sub(r'\D', '', m_cnpj.group(1)) if m_cnpj else ''
            chave_nfse = (
                nota_fiscal.findtext('ChaveValidacao')
                or nota_fiscal.findtext('NumeroNota')
                or ''
            ).strip()
            dados.update({
                'chave_acesso': f'NFSMUN{chave_nfse}' if chave_nfse and not chave_nfse.startswith('NFS') else chave_nfse,
                'emitente_cnpj': cnpj_prest,
                'emitente_nome': (nota_fiscal.findtext('TimbreContribuinteLinha1') or '').strip(),
                'destinatario_cnpj': re.sub(r'\D', '', nota_fiscal.findtext('ClienteCNPJCPF') or ''),
                'destinatario_nome': (nota_fiscal.findtext('ClienteNomeRazaoSocial') or '').strip(),
                'valor_total': _parse_decimal(nota_fiscal.findtext('ValorTotalNota')),
                'numero_nf': (nota_fiscal.findtext('NumeroNota') or '').strip(),
                'serie': (nota_fiscal.findtext('Serie') or '').strip(),
                'data_emissao': _parse_datetime(nota_fiscal.findtext('DataEmissao')),
                'natureza_operacao': (nota_fiscal.findtext('DiscriminacaoServico') or '')[:255],
                'municipio_origem': (nota_fiscal.findtext('ServicoCidade') or '').strip(),
                'papel_empresa': detectar_papel_empresa(root, cnpj_empresa),
            })
            return dados, None

        infnfse = root.find('.//infNFSe')
        if infnfse is not None:
            chave = (infnfse.get('Id', '') or root.findtext('.//chaveAcesso') or '').strip()
            valor_str = (
                root.findtext('.//vNFSe')
                or root.findtext('.//vServ')
                or root.findtext('.//vServPrest/vServ')
                or root.findtext('.//valores/vServ')
                or root.findtext('.//valores/vLiq')
                or root.findtext('.//valores/vBC')
            )
            dados.update({
                'chave_acesso': chave,
                'emitente_cnpj': re.sub(r'\D', '', root.findtext('.//emit/CNPJ') or root.findtext('.//prest/CNPJ') or ''),
                'emitente_nome': (root.findtext('.//emit/xNome') or '').strip(),
                'destinatario_cnpj': re.sub(r'\D', '', root.findtext('.//toma/CNPJ') or root.findtext('.//toma/CPF') or ''),
                'destinatario_nome': (root.findtext('.//toma/xNome') or '').strip(),
                'valor_total': _parse_decimal(valor_str),
                'numero_nf': (root.findtext('.//nNFSe') or '').strip(),
                'serie': (root.findtext('.//DPS/infDPS/serie') or root.findtext('.//serie') or '').strip(),
                'data_emissao': _parse_datetime(root.findtext('.//DPS/infDPS/dhEmi') or root.findtext('.//dhProc')),
                'natureza_operacao': (root.findtext('.//xDescServ') or root.findtext('.//xTribNac') or '').strip()[:255],
                'municipio_origem': (root.findtext('.//xLocPrestacao') or root.findtext('.//xLocEmi') or '').strip(),
                'papel_empresa': detectar_papel_empresa(root, cnpj_empresa),
            })
            return dados, None

        # ABRASF
        chave_ab = (
            root.findtext('.//chaveAcesso')
            or root.findtext('.//CodigoVerificacao')
            or root.findtext('.//InfNfse/Numero')
            or ''
        ).strip()
        numero_ab = (root.findtext('.//InfNfse/Numero') or root.findtext('.//Numero') or '').strip()
        cnpj_ab = re.sub(
            r'\D',
            '',
            root.findtext('.//PrestadorServico/IdentificacaoPrestador/Cnpj') or root.findtext('.//Cnpj') or '',
        )
        if chave_ab and not chave_ab.startswith('NFS') and len(chave_ab) < 20 and cnpj_ab:
            chave_ab = f'NFS{cnpj_ab}{numero_ab or chave_ab}'
        valor_ab = (
            root.findtext('.//ValorServicos')
            or root.findtext('.//Servico/Valores/ValorServicos')
            or root.findtext('.//ValorLiquidoNfse')
        )
        dados.update({
            'chave_acesso': chave_ab,
            'emitente_cnpj': cnpj_ab,
            'emitente_nome': (
                root.findtext('.//PrestadorServico/RazaoSocial') or root.findtext('.//RazaoSocial') or ''
            ).strip(),
            'destinatario_cnpj': re.sub(
                r'\D',
                '',
                root.findtext('.//TomadorServico/IdentificacaoTomador/CpfCnpj/Cnpj') or '',
            ),
            'destinatario_nome': (root.findtext('.//TomadorServico/RazaoSocial') or '').strip(),
            'valor_total': _parse_decimal(valor_ab),
            'numero_nf': numero_ab,
            'serie': (root.findtext('.//IdentificacaoRps/Serie') or '').strip(),
            'data_emissao': _parse_datetime(root.findtext('.//DataEmissao') or root.findtext('.//InfNfse/DataEmissao')),
            'natureza_operacao': (root.findtext('.//Discriminacao') or '').strip()[:255],
            'papel_empresa': detectar_papel_empresa(root, cnpj_empresa),
        })
        return dados, None

    # NF-e / NFC-e / CT-e / MDF-e completos
    if tipo_doc == 'cte':
        chave = _extrair_chave_cte(root)
        valor_str = root.findtext('.//vTPrest') or root.findtext('.//vRec') or root.findtext('.//vCarga')
        numero_nf = (root.findtext('.//nCT') or '').strip()
        modal_code = (root.findtext('.//modal') or '').strip()
        dados['modal_transporte'] = _MODAL_MAP.get(modal_code, modal_code)
        dados['uf_origem'] = (root.findtext('.//UFIni') or '').strip()[:2]
        dados['municipio_origem'] = (root.findtext('.//xMunIni') or '').strip()[:120]
        dados['uf_destino'] = (root.findtext('.//UFFim') or '').strip()[:2]
        dados['municipio_destino'] = (root.findtext('.//xMunFim') or '').strip()[:120]
        dados['destinatario_cnpj'] = re.sub(r'\D', '', root.findtext('.//dest/CNPJ') or root.findtext('.//toma3/CNPJ') or root.findtext('.//toma4/CNPJ') or '')
        dados['destinatario_nome'] = (root.findtext('.//dest/xNome') or root.findtext('.//toma4/xNome') or '').strip()
    elif tipo_doc == 'mdfe':
        chave = _extrair_chave_mdfe(root)
        valor_str = root.findtext('.//vCarga')
        numero_nf = (root.findtext('.//nMDF') or '').strip()
        dados['uf_origem'] = (root.findtext('.//UFIni') or '').strip()[:2]
        dados['uf_destino'] = (root.findtext('.//UFFim') or '').strip()[:2]
    else:
        chave = _extrair_chave_nfe(root)
        if len(chave) >= 22 and chave[20:22] == '65':
            dados['tipo_documento'] = 'nfce'
        valor_str = root.findtext('.//vNF')
        numero_nf = (root.findtext('.//nNF') or '').strip()
        dados['destinatario_cnpj'] = re.sub(r'\D', '', root.findtext('.//dest/CNPJ') or root.findtext('.//dest/CPF') or '')
        dados['destinatario_nome'] = (root.findtext('.//dest/xNome') or '').strip()

    c_stat_prot = (root.findtext('.//infProt/cStat') or root.findtext('.//cStat') or '').strip()
    if c_stat_prot in ('101', '135', '151', '155'):
        dados['situacao'] = 'cancelada'

    dados.update({
        'chave_acesso': chave,
        'emitente_cnpj': re.sub(r'\D', '', root.findtext('.//emit/CNPJ') or ''),
        'emitente_nome': (root.findtext('.//emit/xNome') or '').strip(),
        'emitente_ie': (root.findtext('.//emit/IE') or '').strip(),
        'numero_nf': numero_nf,
        'serie': (root.findtext('.//serie') or '').strip(),
        'data_emissao': _parse_datetime(root.findtext('.//dhEmi') or root.findtext('.//dhAut') or root.findtext('.//dhRecbto')),
        'valor_total': _parse_decimal(valor_str),
        'natureza_operacao': (root.findtext('.//natOp') or '').strip()[:255],
        'protocolo_autorizacao': (root.findtext('.//infProt/nProt') or '').strip(),
        'papel_empresa': detectar_papel_empresa(root, cnpj_empresa),
    })

    return dados, None
