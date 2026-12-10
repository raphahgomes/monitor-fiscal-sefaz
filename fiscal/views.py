"""
Views do Módulo Fiscal — SaaS Multi-Tenant, Multi-CNPJ, Upload PFX e Exportação Contábil.
"""

import csv
import io
import ipaddress
import logging
import re
import socket
import zipfile
from datetime import date
from decimal import Decimal
from urllib.parse import urlparse

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.files.base import ContentFile
from django.db.models import BooleanField, Case, Count, Q, Sum, Value, When
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.utils import timezone
from django.views import View
from django.views.generic import DetailView, ListView, TemplateView

from core.certs import CertificadoInvalidoError, inspecionar_certificado_pfx
from core.encryption import encrypt_bytes
from .accounting_export import gerar_pacote_contabil_zip, salvar_xml_organizado
from .models import (
    ConfiguracaoFiscal,
    DocumentoFiscalEntrada,
    LogConsultaSefaz,
    excluir_configuracao_completa,
)
from .services import (
    EVENTO_CIENCIA,
    EVENTO_CONFIRMACAO,
    EVENTO_DESCONHECIMENTO,
    EVENTO_NAO_REALIZADA,
    download_nfe_completa,
    enviar_manifestacao,
    processar_xml_upload,
)
from .services_nfse import baixar_danfse_pdf_nfse
from .tasks import disparar_busca_nfse_ano_background, disparar_consulta_background

logger = logging.getLogger('fiscal')

MESES = [
    (1, 'Janeiro'), (2, 'Fevereiro'), (3, 'Março'), (4, 'Abril'),
    (5, 'Maio'), (6, 'Junho'), (7, 'Julho'), (8, 'Agosto'),
    (9, 'Setembro'), (10, 'Outubro'), (11, 'Novembro'), (12, 'Dezembro'),
]

MAX_ZIP_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
MAX_ZIP_ENTRIES = 500


def _get_filtro_mes_ano(request):
    try:
        ano = int(request.GET.get('ano', date.today().year))
    except (ValueError, TypeError):
        ano = date.today().year
    raw_mes = (request.GET.get('mes') or '').strip().lower()
    if raw_mes in ('0', 'todos'):
        return 0, ano
    try:
        mes = int(raw_mes) if raw_mes else date.today().month
        if mes < 0 or mes > 12:
            mes = date.today().month
    except (ValueError, TypeError):
        mes = date.today().month
    return mes, ano


def _filtrar_por_mes_ano(qs, mes, ano):
    if mes == 0:
        return qs.filter(
            Q(data_emissao__year=ano)
            | Q(data_emissao__isnull=True, criado_em__year=ano)
        )
    return qs.filter(
        Q(data_emissao__month=mes, data_emissao__year=ano)
        | Q(data_emissao__isnull=True, criado_em__month=mes, criado_em__year=ano)
    )


def _add_filtro_context(ctx, mes, ano):
    ctx['mes'] = mes
    ctx['ano'] = ano
    ctx['anos_disponiveis'] = range(date.today().year - 5, date.today().year + 2)
    ctx['meses'] = MESES
    return ctx


def _aplicar_filtros_docs(request, qs):
    mes, ano = _get_filtro_mes_ano(request)
    qs = _filtrar_por_mes_ano(qs, mes, ano)

    cnpj = re.sub(r'\D', '', request.GET.get('cnpj', ''))
    if cnpj:
        qs = qs.filter(
            Q(configuracao__cnpj=cnpj)
            | Q(emitente_cnpj=cnpj)
            | Q(destinatario_cnpj=cnpj)
        )

    status = request.GET.get('status')
    if status and status != 'todos':
        qs = qs.filter(status_manifestacao=status)

    tipo = request.GET.get('tipo')
    if tipo and tipo != 'todos':
        qs = qs.filter(tipo_documento=tipo)

    situacao = request.GET.get('situacao')
    if situacao and situacao != 'todos':
        qs = qs.filter(situacao=situacao)

    papel = request.GET.get('papel')
    if papel and papel != 'todos':
        qs = qs.filter(papel_empresa=papel)

    busca = (request.GET.get('q') or '').strip()
    if busca:
        qs = qs.filter(
            Q(emitente_nome__icontains=busca)
            | Q(emitente_cnpj__icontains=busca)
            | Q(chave_acesso__icontains=busca)
            | Q(numero_nf__icontains=busca)
        )
    return qs, mes, ano


class TenantFiscalMixin(LoginRequiredMixin):
    """Garante isolamento estrito de queries e RBAC por Organização (tenant)."""

    @staticmethod
    def _get_member_role(request) -> str:
        if request.user.is_superuser:
            return 'admin'
        membro = getattr(request, 'membro_org', None)
        if membro is not None:
            return getattr(membro, 'papel', 'leitura') or 'leitura'
        return 'leitura'

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not getattr(request, 'organizacao', None):
            if request.user.is_superuser:
                return redirect('core:gestao_dashboard')
            return redirect('core:licenca_bloqueada')
        self.organizacao = request.organizacao
        self.licenca = getattr(request, 'licenca', None) or getattr(self.organizacao, 'licenca', None)
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and self._get_member_role(request) == 'leitura':
            return HttpResponseForbidden('Acesso somente leitura: seu perfil não permite alterações.')
        return super().dispatch(request, *args, **kwargs)

    def get_org_configs_qs(self):
        return ConfiguracaoFiscal.objects.filter(organizacao=self.organizacao)

    def get_org_docs_qs(self):
        return DocumentoFiscalEntrada.objects.filter(organizacao=self.organizacao)


# ===========================================================================
# Dashboard Fiscal
# ===========================================================================
class FiscalDashboardView(TenantFiscalMixin, TemplateView):
    template_name = 'fiscal/dashboard.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        qs_base = self.get_org_docs_qs()
        qs_periodo, mes, ano = _aplicar_filtros_docs(self.request, qs_base)
        _add_filtro_context(ctx, mes, ano)

        ctx['total_documentos'] = qs_base.count()
        ctx['total_periodo'] = qs_periodo.count()
        ctx['valor_total'] = qs_periodo.aggregate(total=Sum('valor_total'))['total'] or Decimal('0')

        ctx['sem_manifestacao'] = qs_periodo.filter(status_manifestacao='sem_manifestacao').count()
        ctx['ciencia'] = qs_periodo.filter(status_manifestacao='ciencia').count()
        ctx['confirmadas'] = qs_periodo.filter(status_manifestacao='confirmada').count()
        ctx['desconhecidas'] = qs_periodo.filter(status_manifestacao='desconhecida').count()
        ctx['nao_realizadas'] = qs_periodo.filter(status_manifestacao='nao_realizada').count()

        ctx['total_nfe'] = qs_periodo.filter(tipo_documento='nfe').count()
        ctx['total_nfce'] = qs_periodo.filter(tipo_documento='nfce').count()
        ctx['total_cte'] = qs_periodo.filter(tipo_documento='cte').count()
        ctx['total_mdfe'] = qs_periodo.filter(tipo_documento='mdfe').count()
        ctx['total_nfse'] = qs_periodo.filter(tipo_documento='nfse').count()
        ctx['total_cce'] = qs_periodo.filter(tipo_documento='cce').count()
        ctx['total_resumo'] = qs_periodo.filter(tipo_documento='resumo').count()

        ctx['total_destinatario'] = qs_periodo.filter(papel_empresa='destinatario').count()
        ctx['total_transportador'] = qs_periodo.filter(papel_empresa='transportador').count()

        ctx['ultimos_documentos'] = (
            qs_periodo.select_related('configuracao')
            .annotate(
                tem_xml=Case(
                    When(xml_completo__gt='', then=Value(True)),
                    default=Value(False),
                    output_field=BooleanField(),
                )
            )
            .defer('xml_completo', 'xml_resumo')
            .order_by('-criado_em')[:10]
        )
        ctx['ultimos_logs'] = (
            LogConsultaSefaz.objects.filter(organizacao=self.organizacao)
            .select_related('configuracao')
            .order_by('-data_consulta')[:5]
        )
        configs = list(self.get_org_configs_qs())
        ctx['configs'] = configs
        ctx['config'] = configs[0] if configs else None
        ctx['alertas_certificado'] = [
            c for c in configs
            if not c.tem_certificado
            or c.certificado_vencido
            or (c.dias_vencimento_certificado is not None and c.dias_vencimento_certificado <= 30)
        ]
        ctx['filtro_cnpj'] = re.sub(r'\D', '', self.request.GET.get('cnpj', '')) or 'todos'
        return ctx


# ===========================================================================
# Lista e Detalhe de Documentos Fiscais
# ===========================================================================
class DocumentoFiscalListView(TenantFiscalMixin, ListView):
    model = DocumentoFiscalEntrada
    template_name = 'fiscal/documento_list.html'
    context_object_name = 'documentos'
    paginate_by = 25

    def get_queryset(self):
        qs = (
            self.get_org_docs_qs()
            .select_related('configuracao')
            .annotate(
                tem_xml=Case(
                    When(xml_completo__gt='', then=Value(True)),
                    default=Value(False),
                    output_field=BooleanField(),
                )
            )
            .defer('xml_completo', 'xml_resumo')
        )
        qs, _, _ = _aplicar_filtros_docs(self.request, qs)
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        qs_filtrado, mes, ano = _aplicar_filtros_docs(self.request, self.get_org_docs_qs())
        _add_filtro_context(ctx, mes, ano)

        ctx['total_geral'] = qs_filtrado.count()
        ctx['total_sem_manifestacao'] = qs_filtrado.filter(status_manifestacao='sem_manifestacao').count()
        ctx['total_ciencia'] = qs_filtrado.filter(status_manifestacao='ciencia').count()
        ctx['total_confirmadas'] = qs_filtrado.filter(status_manifestacao='confirmada').count()
        ctx['valor_total'] = qs_filtrado.aggregate(t=Sum('valor_total'))['t'] or Decimal('0')

        ctx['filtro_status'] = self.request.GET.get('status', 'todos')
        ctx['filtro_tipo'] = self.request.GET.get('tipo', 'todos')
        ctx['filtro_situacao'] = self.request.GET.get('situacao', 'todos')
        ctx['filtro_papel'] = self.request.GET.get('papel', 'todos')
        ctx['filtro_busca'] = self.request.GET.get('q', '')
        ctx['filtro_cnpj'] = re.sub(r'\D', '', self.request.GET.get('cnpj', '')) or 'todos'

        for doc in ctx['documentos']:
            if doc.valor_total is None:
                doc.extrair_e_atualizar_valor_total()
        return ctx


class DocumentoFiscalDetailView(TenantFiscalMixin, DetailView):
    model = DocumentoFiscalEntrada
    template_name = 'fiscal/documento_detail.html'
    context_object_name = 'doc'

    def get_queryset(self):
        return self.get_org_docs_qs().select_related('configuracao')

    def get_template_names(self):
        if self.request.GET.get('modal') == '1' or self.request.headers.get('x-requested-with') == 'XMLHttpRequest':
            return ['fiscal/documento_detail_modal.html']
        return [self.template_name]

    def get_object(self, queryset=None):
        obj = super().get_object(queryset)
        if obj and obj.valor_total is None:
            obj.extrair_e_atualizar_valor_total()
        return obj

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        doc = self.object
        ctx['config'] = doc.configuracao or self.get_org_configs_qs().filter(ativo=True).first()
        ctx['itens_detalhados'] = doc.extrair_itens_detalhados()
        ctx['resumo_doc'] = doc.extrair_resumo_estruturado()

        if doc.tipo_documento == 'cce' and doc.chave_referencia:
            ctx['doc_original'] = self.get_org_docs_qs().filter(
                chave_acesso=doc.chave_referencia
            ).first()

        ctx['cces_vinculadas'] = self.get_org_docs_qs().filter(
            chave_referencia=doc.chave_acesso,
            tipo_documento='cce',
        ).order_by('-data_emissao')

        return ctx


# ===========================================================================
# Manifestação do Destinatário, Download XML & Download PDF Oficial
# ===========================================================================
def _safe_fiscal_redirect(next_url: str, fallback_pk: int):
    url = (next_url or '').strip()
    if url.startswith('/fiscal/') and not url.startswith('//'):
        return redirect(url)
    return redirect('fiscal:documento_detail', pk=fallback_pk)


class ManifestacaoView(TenantFiscalMixin, View):
    def post(self, request, pk):
        doc = get_object_or_404(self.get_org_docs_qs(), pk=pk)
        next_url = request.POST.get('next', '')

        if self.licenca and not self.licenca.manifestacao_habilitada:
            messages.error(request, 'Seu plano atual não inclui Manifestação do Destinatário.')
            return _safe_fiscal_redirect(next_url, pk)

        config = doc.configuracao if (doc.configuracao and doc.configuracao.ativo) else None
        if not config:
            config = self.get_org_configs_qs().filter(ativo=True).first()
        if not config:
            messages.error(request, 'Nenhuma configuração fiscal ativa encontrada para esta empresa.')
            return _safe_fiscal_redirect(next_url, pk)

        tipo_evento = request.POST.get('tipo_evento')
        justificativa = ' '.join((request.POST.get('justificativa') or '').split())

        evento_map = {
            'ciencia': EVENTO_CIENCIA,
            'confirmada': EVENTO_CONFIRMACAO,
            'desconhecida': EVENTO_DESCONHECIMENTO,
            'nao_realizada': EVENTO_NAO_REALIZADA,
        }
        codigo_evento = evento_map.get(tipo_evento)
        if not codigo_evento:
            messages.error(request, 'Tipo de evento inválido.')
            return _safe_fiscal_redirect(next_url, pk)

        if tipo_evento == 'nao_realizada' and len(justificativa) < 15:
            messages.error(
                request,
                'Para "Operação não Realizada" (210240), a SEFAZ exige justificativa com no mínimo 15 caracteres.',
            )
            return _safe_fiscal_redirect(next_url, pk)

        if tipo_evento == 'desconhecida' and justificativa and len(justificativa) < 15:
            messages.warning(
                request,
                'A justificativa informada tem menos de 15 caracteres; o evento 210220 foi enviado sem texto adicional conforme padrão SEFAZ.',
            )

        corr_id = getattr(request, 'correlation_id', '')
        sucesso, mensagem = enviar_manifestacao(config, doc, codigo_evento, justificativa, correlation_id=corr_id)
        if sucesso:
            messages.success(request, f'Manifestação registrada com sucesso! {mensagem}')
        else:
            messages.error(request, f'Erro ao enviar manifestação: {mensagem}')
        return _safe_fiscal_redirect(next_url, pk)


class DownloadXMLView(TenantFiscalMixin, View):
    def get(self, request, pk):
        doc = get_object_or_404(self.get_org_docs_qs(), pk=pk)

        if doc.xml_completo:
            response = HttpResponse(doc.xml_completo, content_type='application/xml')
            response['Content-Disposition'] = f'attachment; filename="{doc.get_tipo_documento_display()}_{doc.chave_acesso}.xml"'
            return response

        config = doc.configuracao if (doc.configuracao and doc.configuracao.ativo) else None
        if not config:
            config = self.get_org_configs_qs().filter(ativo=True).first()
        if not config:
            messages.error(request, 'Sem configuração fiscal ativa para baixar o XML.')
            return redirect('fiscal:documento_detail', pk=pk)

        xml_bytes, mensagem = download_nfe_completa(config, doc.chave_acesso)
        if xml_bytes:
            doc.xml_completo = xml_bytes.decode('utf-8', errors='ignore')
            doc.save(update_fields=['xml_completo'])
            salvar_xml_organizado(doc)

            response = HttpResponse(xml_bytes, content_type='application/xml')
            response['Content-Disposition'] = f'attachment; filename="{doc.get_tipo_documento_display()}_{doc.chave_acesso}.xml"'
            return response

        messages.warning(request, f'Não foi possível baixar o XML: {mensagem}')
        return redirect('fiscal:documento_detail', pk=pk)


class DownloadPDFView(TenantFiscalMixin, View):
    """Tenta puxar o PDF oficial (DANFSe no Portal Nacional .gov.br) quando disponível."""

    def get(self, request, pk):
        doc = get_object_or_404(self.get_org_docs_qs(), pk=pk)
        next_url = request.GET.get('next', '')

        if doc.tipo_documento == 'nfse':
            config = doc.configuracao if (doc.configuracao and doc.configuracao.ativo) else None
            if not config:
                config = self.get_org_configs_qs().filter(ativo=True).first()

            pdf_bytes, motivo = baixar_danfse_pdf_nfse(config, doc.chave_acesso)

            # Fallback secundário: URL .gov.br explícita contida no XML da NFS-e municipal
            if not pdf_bytes and doc.xml_completo:
                m_url = re.search(
                    r'(https://[A-Za-z0-9.-]+\.gov\.br/[^\s<"\']*(?:pdf|danfse)[^\s<"\']*)',
                    doc.xml_completo,
                    re.IGNORECASE,
                )
                if m_url:
                    url_pdf = m_url.group(1)
                    is_safe, _ = ImportarXMLUrlView._is_safe_external_url(url_pdf)
                    if is_safe:
                        try:
                            import requests as http_requests
                            resp = http_requests.get(url_pdf, timeout=(10, 20), verify=True, allow_redirects=False)
                            if resp.ok and resp.content and resp.content.startswith(b'%PDF'):
                                pdf_bytes = resp.content
                        except Exception:
                            pass

            if pdf_bytes:
                num = re.sub(r'[^A-Za-z0-9_-]', '', doc.numero_nf_exibicao or str(doc.pk))
                response = HttpResponse(pdf_bytes, content_type='application/pdf')
                response['Content-Disposition'] = f'attachment; filename="DANFSe_{num}.pdf"'
                return response

            messages.warning(
                request,
                motivo or 'O portal oficial da NFS-e não retornou PDF para este documento.',
            )
            return _safe_fiscal_redirect(next_url, pk)

        messages.warning(
            request,
            f'A SEFAZ não disponibiliza PDF oficial para {doc.get_tipo_documento_display()} (somente o XML assinado). '
            'Utilize "Download XML" ou "Exportar → Relatório PDF".',
        )
        return _safe_fiscal_redirect(next_url, pk)


# ===========================================================================
# Forçar Consulta Manual
# ===========================================================================
class ForcarConsultaView(TenantFiscalMixin, View):
    def post(self, request):
        config_id = request.POST.get('config_id')
        modo = disparar_consulta_background(self.organizacao, config_id=config_id or None)
        if modo == 'sem_config':
            messages.warning(request, 'Cadastre e ative ao menos um CNPJ/certificado antes de consultar a SEFAZ.')
            return redirect('fiscal:configuracao')
        messages.success(request, 'Consulta à SEFAZ e Portal NFS-e iniciada em segundo plano. Atualize em instantes.')
        return redirect('fiscal:dashboard')


# ===========================================================================
# Importar XML (Múltiplos XMLs, Pacotes ZIP e Link URL com Anti-SSRF)
# ===========================================================================
def _persistir_xml_importado(xml_bytes: bytes, filename: str, organizacao, configs: list, user):
    dest_cnpj_ref = configs[0].cnpj if configs else (organizacao.documento or '')
    dados, erro = processar_xml_upload(xml_bytes, dest_cnpj_ref)
    if erro:
        return False, f'{filename}: {erro}'

    chave = dados.get('chave_acesso', '')
    if not chave:
        return False, f'{filename}: chave de acesso não encontrada no XML'

    # Determinar qual CNPJ da organização corresponde ao documento
    config_match = None
    cnpjs_doc = {
        re.sub(r'\D', '', dados.get('destinatario_cnpj') or ''),
        re.sub(r'\D', '', dados.get('emitente_cnpj') or ''),
    }
    for cfg in configs:
        if cfg.cnpj in cnpjs_doc:
            config_match = cfg
            break
    if not config_match and configs:
        config_match = configs[0]

    # Reavaliar papel usando o CNPJ da configuração casada
    if config_match and config_match.cnpj != dest_cnpj_ref:
        dados, _ = processar_xml_upload(xml_bytes, config_match.cnpj)

    obj, _created = DocumentoFiscalEntrada.objects.update_or_create(
        organizacao=organizacao,
        chave_acesso=chave,
        defaults={
            'configuracao': config_match,
            'tipo_documento': dados.get('tipo_documento', 'nfe'),
            'papel_empresa': dados.get('papel_empresa', 'destinatario'),
            'origem': 'upload',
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
            'xml_completo': dados.get('xml_completo', ''),
            'chave_referencia': dados.get('chave_referencia', ''),
            'texto_correcao': dados.get('texto_correcao', ''),
            'criado_por': user if (user and user.is_authenticated) else None,
        },
    )

    nome_seguro = re.sub(r'[^A-Za-z0-9._-]', '_', filename.split('/')[-1].split('\\')[-1]) or f'{chave[:20]}.xml'
    obj.arquivo_xml.save(nome_seguro, ContentFile(xml_bytes), save=True)
    salvar_xml_organizado(obj)
    return True, obj


class ImportarXMLView(TenantFiscalMixin, View):
    def get(self, request):
        return render(request, 'fiscal/importar_xml.html')

    def post(self, request):
        arquivos = request.FILES.getlist('arquivos_xml')
        if not arquivos:
            messages.error(request, 'Nenhum arquivo selecionado.')
            return redirect('fiscal:importar_xml')

        configs = list(self.get_org_configs_qs().order_by('-ativo', 'cnpj'))
        sucesso = 0
        erros = []

        for arquivo in arquivos:
            nome_lower = arquivo.name.lower()
            if nome_lower.endswith('.zip'):
                if arquivo.size > MAX_ZIP_UPLOAD_BYTES:
                    erros.append(f'{arquivo.name}: arquivo ZIP excede o limite de 20 MB.')
                    continue
                try:
                    with zipfile.ZipFile(arquivo, 'r') as zf:
                        infos = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith('.xml')]
                        if len(infos) > MAX_ZIP_ENTRIES:
                            erros.append(f'{arquivo.name}: ZIP contém mais de {MAX_ZIP_ENTRIES} XMLs.')
                            continue
                        total_descomp = 0
                        for info in infos:
                            if '..' in info.filename or info.filename.startswith('/'):
                                continue
                            total_descomp += info.file_size
                            if total_descomp > MAX_ZIP_UNCOMPRESSED_BYTES:
                                erros.append(f'{arquivo.name}: conteúdo descompactado excede 50 MB.')
                                break
                            xml_bytes = zf.read(info.filename)
                            ok, res = _persistir_xml_importado(
                                xml_bytes, info.filename, self.organizacao, configs, request.user
                            )
                            if ok:
                                sucesso += 1
                            else:
                                erros.append(res)
                except zipfile.BadZipFile:
                    erros.append(f'{arquivo.name}: arquivo ZIP corrompido ou inválido.')
                continue

            if not nome_lower.endswith('.xml'):
                erros.append(f'{arquivo.name}: formato não suportado (envie .xml ou .zip).')
                continue

            try:
                ok, res = _persistir_xml_importado(
                    arquivo.read(), arquivo.name, self.organizacao, configs, request.user
                )
                if ok:
                    sucesso += 1
                else:
                    erros.append(res)
            except Exception as exc:
                erros.append(f'{arquivo.name}: {exc}')
                logger.error(f'Erro ao importar XML {arquivo.name}: {exc}', exc_info=True)

        if sucesso:
            messages.success(request, f'{sucesso} documento(s) importado(s) com sucesso!')
        for erro in erros[:5]:
            messages.warning(request, erro)
        if len(erros) > 5:
            messages.warning(request, f'...e mais {len(erros) - 5} erro(s).')

        return redirect('fiscal:documento_list')


class ImportarXMLUrlView(TenantFiscalMixin, View):
    """Importa XML a partir de uma URL externa com proteção contra SSRF."""

    @staticmethod
    def _is_safe_external_url(url: str) -> tuple[bool, str]:
        try:
            parsed = urlparse(url)
            if parsed.scheme not in ('http', 'https'):
                return False, 'URL inválida. Informe um link http:// ou https://.'
            hostname = parsed.hostname
            if not hostname:
                return False, 'Hostname inválido na URL informada.'
            if hostname.lower() in ('localhost', 'host.docker.internal', 'metadata.google.internal'):
                return False, 'Acesso a endereços locais ou internos não é permitido.'
            addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == 'https' else 80))
            for item in addr_info:
                ip_obj = ipaddress.ip_address(item[4][0])
                if (
                    ip_obj.is_private
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_reserved
                    or ip_obj.is_unspecified
                ):
                    return False, 'Acesso a redes privadas ou endereços internos bloqueado por segurança (SSRF).'
            return True, ''
        except Exception:
            return False, 'Não foi possível resolver ou validar o domínio informado.'

    def post(self, request):
        import requests as http_requests

        url_xml = (request.POST.get('url_xml') or '').strip()
        if not url_xml:
            messages.error(request, 'Nenhuma URL informada.')
            return redirect('fiscal:importar_xml')

        is_safe, err_msg = self._is_safe_external_url(url_xml)
        if not is_safe:
            messages.error(request, err_msg)
            return redirect('fiscal:importar_xml')

        try:
            resp = http_requests.get(
                url_xml,
                timeout=(10, 30),
                verify=True,
                allow_redirects=False,
                headers={'User-Agent': 'MonitorFiscal/2.0'},
            )
            resp.raise_for_status()
        except http_requests.exceptions.RequestException as exc:
            messages.error(request, f'Erro ao acessar URL: {exc}')
            return redirect('fiscal:importar_xml')

        content = resp.content
        if len(content) > 5 * 1024 * 1024:
            messages.error(request, 'Conteúdo da URL excede o limite de 5 MB.')
            return redirect('fiscal:importar_xml')

        if '<' not in content[:500].decode('utf-8', errors='ignore'):
            messages.error(request, 'O conteúdo retornado pela URL não parece ser um XML válido.')
            return redirect('fiscal:importar_xml')

        configs = list(self.get_org_configs_qs().order_by('-ativo', 'cnpj'))
        ok, res = _persistir_xml_importado(content, 'importado_url.xml', self.organizacao, configs, request.user)
        if not ok:
            messages.error(request, str(res))
            return redirect('fiscal:importar_xml')

        messages.success(request, f'Documento {res.get_tipo_documento_display()} Nº {res.numero_nf_exibicao} importado com sucesso!')
        return redirect('fiscal:documento_detail', pk=res.pk)


# ===========================================================================
# Exportações: Excel, CSV, PDF/Impressão e Pacote Contábil ZIP
# ===========================================================================
class ExportarExcelView(TenantFiscalMixin, View):
    def get(self, request):
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter

        qs, mes, ano = _aplicar_filtros_docs(
            request,
            self.get_org_docs_qs().select_related('configuracao').defer('xml_completo', 'xml_resumo'),
        )

        wb = Workbook()
        ws = wb.active
        ws.title = 'Documentos Fiscais'

        header_font = Font(bold=True, color='FFFFFF')
        header_fill = PatternFill(start_color='1E3A8A', end_color='1E3A8A', fill_type='solid')
        header_alignment = Alignment(horizontal='center', vertical='center')
        thin_border = Border(
            left=Side(style='thin'), right=Side(style='thin'),
            top=Side(style='thin'), bottom=Side(style='thin'),
        )
        currency_format = 'R$ #,##0.00'

        headers = [
            'Tipo', 'Papel', 'Nº Doc', 'Série', 'Emitente', 'CNPJ Emitente',
            'Valor (R$)', 'Emissão', 'Situação', 'Manifestação', 'Origem',
            'Chave de Acesso', 'Observações',
        ]
        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = header_alignment
            cell.border = thin_border

        for row_num, doc in enumerate(qs, 2):
            data = [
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
                doc.get_origem_display(),
                doc.chave_acesso,
                doc.observacoes or '',
            ]
            for col, value in enumerate(data, 1):
                cell = ws.cell(row=row_num, column=col, value=value)
                cell.border = thin_border
                if col == 7 and isinstance(value, float):
                    cell.number_format = currency_format

        for i, width in enumerate([10, 16, 10, 6, 35, 20, 15, 12, 12, 22, 14, 46, 30], 1):
            ws.column_dimensions[get_column_letter(i)].width = width
        ws.freeze_panes = 'A2'

        buffer = io.BytesIO()
        wb.save(buffer)
        buffer.seek(0)

        mes_nome = 'Ano_Inteiro' if mes == 0 else dict(MESES).get(mes, '')
        filename = f"documentos_fiscais_{mes_nome}_{ano}_{timezone.now().strftime('%Y%m%d_%H%M')}.xlsx"
        response = HttpResponse(
            buffer.getvalue(),
            content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        )
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response


class ExportarCSVView(TenantFiscalMixin, View):
    def get(self, request):
        qs, mes, ano = _aplicar_filtros_docs(
            request,
            self.get_org_docs_qs().defer('xml_completo', 'xml_resumo'),
        )
        mes_nome = 'Ano_Inteiro' if mes == 0 else dict(MESES).get(mes, '')
        filename = f"documentos_fiscais_{mes_nome}_{ano}_{timezone.now().strftime('%Y%m%d_%H%M')}.csv"

        response = HttpResponse(content_type='text/csv; charset=utf-8')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        response.write('\ufeff')

        writer = csv.writer(response, delimiter=';')
        writer.writerow([
            'Tipo', 'Papel', 'Nº Doc', 'Série', 'Emitente', 'CNPJ Emitente',
            'Valor (R$)', 'Emissão', 'Situação', 'Manifestação', 'Origem',
            'Chave de Acesso', 'Observações',
        ])
        for doc in qs:
            val = str(doc.valor_total).replace('.', ',') if doc.valor_total is not None else ''
            writer.writerow([
                doc.get_tipo_documento_display(),
                doc.get_papel_empresa_display(),
                doc.numero_nf_exibicao or '',
                doc.serie or '',
                doc.emitente_nome_exibicao or '',
                doc.cnpj_formatado,
                val,
                doc.data_emissao.strftime('%d/%m/%Y') if doc.data_emissao else '',
                (doc.situacao or '').capitalize(),
                doc.get_status_manifestacao_display(),
                doc.get_origem_display(),
                doc.chave_acesso,
                (doc.observacoes or '').replace('\n', ' ').replace('\r', ''),
            ])
        return response


class ExportarPDFView(TenantFiscalMixin, View):
    def get(self, request):
        from django.conf import settings

        qs, mes, ano = _aplicar_filtros_docs(
            request,
            self.get_org_docs_qs().defer('xml_completo', 'xml_resumo'),
        )
        valor_total = qs.aggregate(t=Sum('valor_total'))['t'] or Decimal('0')
        mes_nome = f'Ano Inteiro ({ano})' if mes == 0 else dict(MESES).get(mes, '')
        mes_slug = 'Ano_Inteiro' if mes == 0 else dict(MESES).get(mes, '')
        tipo_counts = qs.values('tipo_documento').annotate(c=Count('id'))
        tipo_map = {item['tipo_documento']: item['c'] for item in tipo_counts}

        ctx = {
            'documentos': qs,
            'mes': mes,
            'ano': ano,
            'mes_nome': mes_nome,
            'valor_total': valor_total,
            'total_docs': qs.count(),
            'total_nfe': tipo_map.get('nfe', 0),
            'total_cte': tipo_map.get('cte', 0),
            'total_mdfe': tipo_map.get('mdfe', 0),
            'total_nfse': tipo_map.get('nfse', 0),
            'data_geracao': timezone.now(),
            'empresa_nome': self.organizacao.nome_exibicao or self.organizacao.nome,
            'cor_primaria': self.organizacao.cor_primaria or '#1d4ed8',
            'modo_impressao': False,
        }

        try:
            import weasyprint
            html = render_to_string('fiscal/export_pdf.html', ctx)
            pdf = weasyprint.HTML(string=html, base_url=str(settings.BASE_DIR)).write_pdf()
            filename = f'documentos_fiscais_{mes_slug}_{ano}.pdf'
            response = HttpResponse(pdf, content_type='application/pdf')
            response['Content-Disposition'] = f'attachment; filename="{filename}"'
            return response
        except (ImportError, OSError):
            ctx['modo_impressao'] = True
            return render(request, 'fiscal/export_pdf.html', ctx)


class ExportarPacoteContabilView(TenantFiscalMixin, View):
    """Exporta pacote .zip organizado por CNPJ/Ano-Mês/Tipo + Planilha Resumo Excel."""

    def get(self, request):
        qs, mes, ano = _aplicar_filtros_docs(request, self.get_org_docs_qs())
        zip_buf = gerar_pacote_contabil_zip(
            qs,
            mes=mes,
            ano=ano,
            nome_empresa=self.organizacao.nome,
        )
        filename = (
            f'pacote_contabil_{self.organizacao.slug}_{ano}_completo.zip'
            if mes == 0
            else f'pacote_contabil_{self.organizacao.slug}_{ano}_{mes:02d}.zip'
        )
        response = HttpResponse(zip_buf.getvalue(), content_type='application/zip')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response


class BuscarHistoricoNFSeView(TenantFiscalMixin, View):
    """Dispara varredura retroativa mês a mês de NFS-e Nacional para um ano inteiro (ex.: 2026)."""

    def post(self, request):
        try:
            ano = int(request.POST.get('ano') or date.today().year)
        except (ValueError, TypeError):
            ano = date.today().year
        if ano < 2020 or ano > date.today().year + 1:
            ano = date.today().year

        config_id = request.POST.get('config_id') or None
        modo = disparar_busca_nfse_ano_background(self.organizacao, ano=ano, config_id=config_id)
        if modo == 'sem_config':
            messages.warning(request, 'Cadastre e ative ao menos um CNPJ/certificado antes de buscar o histórico de NFS-e.')
            return redirect('fiscal:configuracao')

        messages.success(
            request,
            f'Busca completa de NFS-e para o ano {ano} iniciada em segundo plano (varrendo mês a mês com XML Sefin Nacional). Atualize em alguns segundos.',
        )
        next_url = (request.POST.get('next') or '').strip()
        if next_url.startswith('/fiscal/') and not next_url.startswith('//'):
            return redirect(next_url)
        return redirect(f"/fiscal/?mes=0&ano={ano}")


# ===========================================================================
# Configuração Multi-CNPJ & Upload de Certificado Digital (.pfx / .p12)
# ===========================================================================
class ConfiguracaoFiscalView(TenantFiscalMixin, View):
    def _render_ctx(self, request, edit_cfg=None):
        configs = list(self.get_org_configs_qs().order_by('cnpj'))
        logs = (
            LogConsultaSefaz.objects.filter(organizacao=self.organizacao)
            .select_related('configuracao')
            .order_by('-data_consulta')[:20]
        )
        return render(request, 'fiscal/configuracao.html', {
            'configs': configs,
            'config': edit_cfg,
            'logs': logs,
            'licenca': self.licenca,
            'cota_usada': len(configs),
            'cota_maxima': self.licenca.max_cnpjs if self.licenca else 1,
        })

    def get(self, request):
        edit_id = request.GET.get('editar')
        edit_cfg = None
        if edit_id:
            edit_cfg = self.get_org_configs_qs().filter(pk=edit_id).first()
        return self._render_ctx(request, edit_cfg=edit_cfg)

    def post(self, request):
        acao = request.POST.get('acao', 'salvar')
        config_id = request.POST.get('config_id')
        role = self._get_member_role(request)

        if acao != 'consultar_agora' and role != 'admin':
            return HttpResponseForbidden('Apenas administradores da organização podem alterar certificados ou configurações fiscais.')

        if acao == 'toggle_ativo' and config_id:
            cfg = get_object_or_404(self.get_org_configs_qs(), pk=config_id)
            cfg.ativo = not cfg.ativo
            cfg.save(update_fields=['ativo'])
            messages.success(request, f'Monitoramento do CNPJ {cfg.cnpj_formatado} {"ativado" if cfg.ativo else "pausado"}.')
            return redirect('fiscal:configuracao')

        if acao == 'reset_nsu' and config_id:
            cfg = get_object_or_404(self.get_org_configs_qs(), pk=config_id)
            cfg.ult_nsu = '000000000000000'
            cfg.max_nsu = '000000000000000'
            cfg.save(update_fields=['ult_nsu', 'max_nsu'])
            messages.success(
                request,
                f'NSU do CNPJ {cfg.cnpj_formatado} reiniciado para 000000000000000. Na próxima consulta liberada pela SEFAZ, os últimos 90 dias de NF-e/CT-e/MDF-e serão rebaixados.',
            )
            return redirect('fiscal:configuracao')

        if acao == 'excluir' and config_id:
            cfg = get_object_or_404(self.get_org_configs_qs(), pk=config_id)
            cnpj_fmt = cfg.cnpj_formatado
            docs_removidos = excluir_configuracao_completa(cfg)
            messages.info(
                request,
                f'Certificado do CNPJ {cnpj_fmt} removido com sucesso ({docs_removidos} documento(s) e histórico vinculados apagados).',
            )
            return redirect('fiscal:configuracao')

        if acao == 'consultar_agora' and config_id:
            cfg = get_object_or_404(self.get_org_configs_qs(), pk=config_id)
            disparar_consulta_background(self.organizacao, config_id=cfg.pk)
            messages.success(request, f'Consulta disparada para {cfg.cnpj_formatado}.')
            return redirect('fiscal:configuracao')

        # Criar ou atualizar configuração + validar upload PFX
        cfg = None
        if config_id:
            cfg = get_object_or_404(self.get_org_configs_qs(), pk=config_id)

        cnpj_input = re.sub(r'\D', '', request.POST.get('cnpj') or '')
        razao_input = (request.POST.get('razao_social') or '').strip()
        uf_codigo = (request.POST.get('uf_codigo') or '35').strip()[:2]
        ambiente = int(request.POST.get('ambiente') or 1)
        ativo = request.POST.get('ativo') == 'on'
        ciencia_auto = request.POST.get('ciencia_automatica') == 'on'
        # caminho_certificado não é aceito via formulário web por segurança (previne leitura arbitrária no container)
        nova_senha = (request.POST.get('senha_certificado') or '').strip()
        arquivo_pfx = request.FILES.get('arquivo_pfx')

        cert_info = None
        pfx_bytes = None
        if arquivo_pfx:
            if arquivo_pfx.size > 5 * 1024 * 1024:
                messages.error(request, 'O arquivo do certificado excede o limite de 5 MB.')
                return self._render_ctx(request, edit_cfg=cfg)

            pfx_bytes = arquivo_pfx.read()
            senha_teste = nova_senha or (cfg.senha_certificado if cfg else '')
            try:
                cert_info = inspecionar_certificado_pfx(pfx_bytes, senha_teste)
            except CertificadoInvalidoError as exc:
                messages.error(request, str(exc))
                return self._render_ctx(request, edit_cfg=cfg)

            if cert_info['expirado']:
                messages.error(
                    request,
                    f"Certificado expirado em {cert_info['valido_ate']:%d/%m/%Y}. Envie um certificado A1 válido.",
                )
                return self._render_ctx(request, edit_cfg=cfg)

            if not cnpj_input and cert_info['cnpj']:
                cnpj_input = cert_info['cnpj']
            if not razao_input and cert_info['razao_social']:
                razao_input = cert_info['razao_social']

        if not cnpj_input and cfg:
            cnpj_input = cfg.cnpj

        if not cnpj_input or len(cnpj_input) != 14:
            messages.error(request, 'Informe um CNPJ válido (14 dígitos) ou envie um certificado A1 ICP-Brasil que contenha o CNPJ.')
            return self._render_ctx(request, edit_cfg=cfg)

        if not cfg:
            cfg = self.get_org_configs_qs().filter(cnpj=cnpj_input).first()

        # Validar cota da licença ao adicionar novo CNPJ
        if cfg is None and self.licenca:
            if self.get_org_configs_qs().count() >= self.licenca.max_cnpjs:
                messages.error(
                    request,
                    f'Limite de {self.licenca.max_cnpjs} CNPJ(s) do seu plano ({self.licenca.get_plano_display()}) atingido. '
                    'Solicite ampliação ao suporte.',
                )
                return self._render_ctx(request, edit_cfg=None)

        if cfg is None:
            cfg = ConfiguracaoFiscal(organizacao=self.organizacao, cnpj=cnpj_input)

        cfg.cnpj = cnpj_input
        cfg.razao_social = razao_input or cfg.razao_social
        cfg.uf_codigo = uf_codigo or '35'
        cfg.ambiente = ambiente
        cfg.ativo = ativo
        cfg.ciencia_automatica = ciencia_auto
        if nova_senha:
            cfg.senha_certificado = nova_senha

        if pfx_bytes is not None and cert_info is not None:
            cfg.certificado_pfx_criptografado = encrypt_bytes(pfx_bytes)
            cfg.certificado_nome_arquivo = arquivo_pfx.name[:255]
            cfg.certificado_titular = cert_info['titular'][:255]
            cfg.certificado_emissor = cert_info['emissor'][:255]
            cfg.certificado_valido_ate = cert_info['valido_ate']

        cfg.save()
        messages.success(
            request,
            f'Configuração fiscal salva para {cfg.razao_social or cfg.cnpj_formatado} ({cfg.cnpj_formatado})!',
        )
        return redirect('fiscal:configuracao')


class FiscalTotaisView(TenantFiscalMixin, View):
    def get(self, request):
        qs, _, _ = _aplicar_filtros_docs(request, self.get_org_docs_qs())
        return JsonResponse({
            'total': qs.count(),
            'sem_manifestacao': qs.filter(status_manifestacao='sem_manifestacao').count(),
            'ciencia': qs.filter(status_manifestacao='ciencia').count(),
            'confirmadas': qs.filter(status_manifestacao='confirmada').count(),
            'valor_total': str(qs.aggregate(t=Sum('valor_total'))['t'] or '0'),
        })
