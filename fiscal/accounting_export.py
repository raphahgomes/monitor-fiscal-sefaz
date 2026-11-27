"""
Exportação e organização automática de XMLs para Contabilidade.

Estrutura padrão gerada:
  - Em disco (MEDIA_ROOT): contabilidade/{org_slug}/{cnpj}/{ano}/{mes}/{tipo}/{chave}.xml
  - Em pacote ZIP: {cnpj}/{ano}-{mes}/{tipo}/{chave}.xml + Resumo_Fiscal_{mes}_{ano}.xlsx
"""

import io
import logging
import re
import zipfile
from pathlib import Path

from django.conf import settings

logger = logging.getLogger('fiscal')

_TIPO_PASTAS = {
    'nfe': 'NFe',
    'nfce': 'NFCe',
    'cte': 'CTe',
    'mdfe': 'MDFe',
    'nfse': 'NFSe',
    'cce': 'CCe',
    'evento': 'Eventos',
    'resumo': 'Resumos',
}


def _safe_segment(val: str, fallback: str = 'geral') -> str:
    cleaned = re.sub(r'[^A-Za-z0-9._-]', '', (val or '').strip())
    return cleaned or fallback


def salvar_xml_organizado(doc) -> Path | None:
    """
    Salva cópia idempotente do XML completo na árvore contábil da organização.
    """
    if not doc or not doc.xml_completo or not doc.organizacao_id:
        return None
    if not getattr(doc.organizacao, 'auto_exportar_xml', False):
        return None

    dt = doc.data_emissao or doc.criado_em
    ano = str(dt.year) if dt else 'sem-data'
    mes = f'{dt.month:02d}' if dt else '00'
    cnpj_pasta = _safe_segment(
        (doc.configuracao.cnpj if doc.configuracao else '') or doc.organizacao.documento,
        fallback='empresa',
    )
    tipo_pasta = _TIPO_PASTAS.get(doc.tipo_documento, 'Outros')
    chave_nome = _safe_segment(doc.chave_acesso, fallback=f'doc_{doc.pk}')

    base_dir = Path(settings.MEDIA_ROOT) / 'contabilidade' / _safe_segment(doc.organizacao.slug)
    destino_dir = base_dir / cnpj_pasta / ano / mes / tipo_pasta
    destino_dir.mkdir(parents=True, exist_ok=True)
    destino_arquivo = destino_dir / f'{chave_nome}.xml'

    try:
        destino_arquivo.write_text(doc.xml_completo, encoding='utf-8')
        return destino_arquivo
    except Exception as exc:
        logger.warning(f'Falha ao salvar XML organizado em {destino_arquivo}: {exc}')
        return None


def gerar_pacote_contabil_zip(qs, mes: int, ano: int, nome_empresa: str = '') -> io.BytesIO:
    """
    Gera um pacote .zip em memória contendo:
      1. XMLs organizados em pastas `{CNPJ}/{Ano}-{Mes}/{Tipo}/{chave}.xml`
      2. Planilha `Resumo_Fiscal_{Mes}_{Ano}.xlsx` na raiz do ZIP.
    """
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    buffer = io.BytesIO()

    wb = Workbook()
    ws = wb.active
    ws.title = 'Documentos Fiscais'

    header_font = Font(bold=True, color='FFFFFF')
    header_fill = PatternFill(start_color='1E3A8A', end_color='1E3A8A', fill_type='solid')
    header_alignment = Alignment(horizontal='center', vertical='center')
    thin_border = Border(
        left=Side(style='thin'),
        right=Side(style='thin'),
        top=Side(style='thin'),
        bottom=Side(style='thin'),
    )
    currency_format = 'R$ #,##0.00'

    headers = [
        'CNPJ Empresa', 'Tipo', 'Papel', 'Nº Doc', 'Série',
        'Emitente', 'CNPJ Emitente', 'Valor (R$)', 'Emissão',
        'Situação', 'Manifestação', 'Chave de Acesso', 'Arquivo XML no ZIP',
    ]
    for col, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = header_alignment
        cell.border = thin_border

    with zipfile.ZipFile(buffer, mode='w', compression=zipfile.ZIP_DEFLATED) as zf:
        usados = set()
        for row_num, doc in enumerate(qs.select_related('configuracao'), 2):
            cnpj_cfg = _safe_segment(doc.configuracao.cnpj if doc.configuracao else '', fallback='empresa')
            tipo_pasta = _TIPO_PASTAS.get(doc.tipo_documento, 'Outros')
            chave_nome = _safe_segment(doc.chave_acesso, fallback=f'doc_{doc.pk}')
            dt_doc = doc.data_emissao or doc.criado_em
            mes_pasta = doc.data_emissao.month if doc.data_emissao else (dt_doc.month if dt_doc else (mes or 1))
            pasta_mes = f'{ano}-{mes_pasta:02d}' if mes == 0 else f'{ano}-{mes:02d}'

            xml_rel_path = ''
            conteudo_xml = doc.xml_completo or doc.xml_resumo
            if conteudo_xml:
                sufixo = '' if doc.xml_completo else '_resumo'
                pasta_final = tipo_pasta if doc.xml_completo else 'Resumos'
                cand = f'{cnpj_cfg}/{pasta_mes}/{pasta_final}/{chave_nome}{sufixo}.xml'
                if cand not in usados:
                    zf.writestr(cand, conteudo_xml.encode('utf-8'))
                    usados.add(cand)
                xml_rel_path = cand

            row_vals = [
                doc.configuracao.cnpj_formatado if doc.configuracao else nome_empresa,
                doc.get_tipo_documento_display(),
                doc.get_papel_empresa_display(),
                doc.numero_nf_exibicao or '',
                doc.serie or '',
                doc.emitente_nome_exibicao or '',
                doc.cnpj_formatado,
                float(doc.valor_total) if doc.valor_total is not None else '',
                doc.data_emissao.strftime('%d/%m/%Y') if doc.data_emissao else '',
                (doc.situacao or '').capitalize(),
                doc.get_status_manifestacao_display(),
                doc.chave_acesso,
                xml_rel_path or 'Sem XML',
            ]
            for col, value in enumerate(row_vals, 1):
                cell = ws.cell(row=row_num, column=col, value=value)
                cell.border = thin_border
                if col == 8 and isinstance(value, float):
                    cell.number_format = currency_format

        widths = [20, 10, 15, 12, 7, 34, 20, 15, 12, 12, 22, 46, 48]
        for idx, width in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(idx)].width = width
        ws.freeze_panes = 'A2'

        xlsx_buf = io.BytesIO()
        wb.save(xlsx_buf)
        nome_resumo = f'Resumo_Fiscal_{ano}_Completo.xlsx' if mes == 0 else f'Resumo_Fiscal_{mes:02d}_{ano}.xlsx'
        zf.writestr(nome_resumo, xlsx_buf.getvalue())

    buffer.seek(0)
    return buffer
