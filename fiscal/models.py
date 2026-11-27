"""
Modelos do Módulo Fiscal — Multi-Tenant e Multi-CNPJ.

Armazena configurações/certificados por organização e documentos fiscais
(NF-e, NFC-e, CT-e, MDF-e, NFS-e, CC-e) estritamente isolados por tenant.
"""

import re
import shutil
from decimal import Decimal
from pathlib import Path

from django.conf import settings
from django.db import models, transaction
from django.db.models import Q
from django.utils import timezone

from core.encryption import EncryptedCharField, EncryptedTextField


def is_nome_valido(nome: str | None) -> bool:
    """Verifica se o nome de um emitente é válido (não vazio, não traço, não numérico)."""
    if not nome:
        return False
    n = str(nome).strip()
    if not n or n in ('—', '-', 'N/A', 'n/a', 'None', 'null', '0'):
        return False
    if len(n) < 2 or n.isdigit():
        return False
    return True


class ConfiguracaoFiscal(models.Model):
    """
    Configuração por CNPJ e Certificado A1 (.pfx/.p12) pertencente a uma Organização.
    O binário do certificado e a senha são armazenados criptografados com AES-256.
    """

    organizacao = models.ForeignKey(
        'core.Organizacao',
        on_delete=models.CASCADE,
        related_name='configuracoes_fiscais',
        verbose_name='Organização',
    )
    cnpj = models.CharField(
        max_length=14,
        verbose_name='CNPJ',
        help_text='CNPJ da empresa (somente números)',
    )
    razao_social = models.CharField(
        max_length=255,
        blank=True,
        default='',
        verbose_name='Razão Social',
    )
    uf_codigo = models.CharField(
        max_length=2,
        default='35',
        verbose_name='Código UF',
        help_text='Código IBGE da UF (ex: 35 = SP)',
    )
    ambiente = models.IntegerField(
        choices=[(1, 'Produção'), (2, 'Homologação')],
        default=1,
        verbose_name='Ambiente SEFAZ',
    )

    # Certificado digital armazenado com criptografia AES-256 no banco
    certificado_pfx_criptografado = EncryptedTextField(
        blank=True,
        default='',
        verbose_name='Certificado PFX Criptografado',
    )
    certificado_nome_arquivo = models.CharField(
        max_length=255,
        blank=True,
        default='',
        verbose_name='Nome do Arquivo PFX',
    )
    certificado_titular = models.CharField(
        max_length=255,
        blank=True,
        default='',
        verbose_name='Titular do Certificado',
    )
    certificado_emissor = models.CharField(
        max_length=255,
        blank=True,
        default='',
        verbose_name='Autoridade Certificadora',
    )
    certificado_valido_ate = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Validade do Certificado',
    )

    # Caminho opcional em disco (fallback legado/servidor dedicado)
    caminho_certificado = models.CharField(
        max_length=500,
        blank=True,
        default='',
        verbose_name='Caminho do Certificado PFX (Opcional)',
    )
    senha_certificado = EncryptedCharField(
        max_length=200,
        blank=True,
        default='',
        verbose_name='Senha do Certificado',
        help_text='Armazenada de forma criptografada (AES-256)',
    )

    # Controle de consulta — NFe/CTe/MDFe
    ult_nsu = models.CharField(
        max_length=20,
        default='000000000000000',
        verbose_name='Último NSU',
    )
    max_nsu = models.CharField(
        max_length=20,
        default='000000000000000',
        verbose_name='Max NSU',
    )

    # Controle de consulta — NFS-e Nacional
    ult_nsu_nfse = models.CharField(
        max_length=20,
        default='000000000000000',
        verbose_name='Último NSU (NFS-e)',
    )
    max_nsu_nfse = models.CharField(
        max_length=20,
        default='000000000000000',
        verbose_name='Max NSU (NFS-e)',
    )
    ultima_consulta_nfse = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Última Consulta NFS-e',
    )

    ultima_consulta = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Última Consulta SEFAZ',
    )
    ativo = models.BooleanField(default=True, verbose_name='Monitoramento Ativo')
    ciencia_automatica = models.BooleanField(
        default=False,
        verbose_name='Ciência Automática da Operação',
        help_text='Envia Ciência automaticamente para liberar o XML completo de NF-es recebidas',
    )
    bloqueado_ate = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Cooldown Consumo Indevido (cStat 656)',
    )
    em_consulta = models.BooleanField(default=False, verbose_name='Consulta em Andamento')

    class Meta:
        verbose_name = 'Configuração Fiscal'
        verbose_name_plural = 'Configurações Fiscais'
        ordering = ['cnpj']
        constraints = [
            models.UniqueConstraint(fields=['organizacao', 'cnpj'], name='uniq_config_org_cnpj'),
        ]

    @property
    def cnpj_formatado(self) -> str:
        c = re.sub(r'\D', '', self.cnpj or '')
        if len(c) == 14:
            return f'{c[:2]}.{c[2:5]}.{c[5:8]}/{c[8:12]}-{c[12:]}'
        return self.cnpj

    @property
    def tem_certificado(self) -> bool:
        return bool(self.certificado_pfx_criptografado or self.caminho_certificado)

    @property
    def certificado_vencido(self) -> bool:
        if not self.certificado_valido_ate:
            return False
        return timezone.now() > self.certificado_valido_ate

    @property
    def dias_vencimento_certificado(self):
        if not self.certificado_valido_ate:
            return None
        return (self.certificado_valido_ate - timezone.now()).days

    def __str__(self):
        nome = self.razao_social or self.cnpj_formatado
        return f'{nome} ({self.cnpj_formatado}) — {"Prod" if self.ambiente == 1 else "Homolog"}'


class DocumentoFiscalEntrada(models.Model):
    """Documento fiscal eletrônico armazenado por Organização."""

    TIPO_DOCUMENTO_CHOICES = [
        ('nfe', 'NF-e'),
        ('cte', 'CT-e'),
        ('mdfe', 'MDF-e'),
        ('nfse', 'NFS-e'),
        ('nfce', 'NFC-e'),
        ('cce', 'CC-e (Carta de Correção)'),
        ('evento', 'Evento'),
        ('resumo', 'Resumo'),
    ]

    PAPEL_EMPRESA_CHOICES = [
        ('destinatario', 'Destinatário (Compra)'),
        ('transportador', 'Transportador'),
        ('emitente', 'Emitente'),
        ('terceiro', 'Terceiro / Mencionado'),
    ]

    STATUS_MANIFESTACAO_CHOICES = [
        ('sem_manifestacao', 'Sem Manifestação'),
        ('ciencia', 'Ciência da Operação'),
        ('confirmada', 'Operação Confirmada'),
        ('desconhecida', 'Desconhecimento da Operação'),
        ('nao_realizada', 'Operação não Realizada'),
    ]

    ORIGEM_CHOICES = [
        ('sefaz', 'SEFAZ (DistribuicaoDFe)'),
        ('upload', 'Upload Manual'),
        ('cce', 'Carta de Correção'),
    ]

    STATUS_BADGES = {
        'sem_manifestacao': ('bg-amber-100 text-amber-800', 'fas fa-clock'),
        'ciencia': ('bg-sky-100 text-sky-800', 'fas fa-eye'),
        'confirmada': ('bg-emerald-100 text-emerald-800', 'fas fa-check-circle'),
        'desconhecida': ('bg-rose-100 text-rose-800', 'fas fa-times-circle'),
        'nao_realizada': ('bg-slate-200 text-slate-800', 'fas fa-ban'),
    }

    TIPO_BADGES = {
        'nfe': ('bg-blue-100 text-blue-700', 'fas fa-file-invoice'),
        'cte': ('bg-indigo-100 text-indigo-700', 'fas fa-truck'),
        'mdfe': ('bg-orange-100 text-orange-700', 'fas fa-route'),
        'nfse': ('bg-teal-100 text-teal-700', 'fas fa-file-contract'),
        'nfce': ('bg-emerald-100 text-emerald-700', 'fas fa-receipt'),
        'cce': ('bg-amber-100 text-amber-700', 'fas fa-pen'),
        'evento': ('bg-slate-100 text-slate-700', 'fas fa-bell'),
        'resumo': ('bg-slate-100 text-slate-600', 'fas fa-file'),
    }

    PAPEL_BADGES = {
        'destinatario': ('bg-blue-100 text-blue-700', 'Destinatário'),
        'transportador': ('bg-indigo-100 text-indigo-700', 'Transportador'),
        'emitente': ('bg-emerald-100 text-emerald-700', 'Emitente'),
        'terceiro': ('bg-slate-100 text-slate-700', 'Terceiro'),
    }

    # Tenant & Configuração de origem
    organizacao = models.ForeignKey(
        'core.Organizacao',
        on_delete=models.CASCADE,
        related_name='documentos_fiscais',
        verbose_name='Organização',
    )
    configuracao = models.ForeignKey(
        ConfiguracaoFiscal,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='documentos',
        verbose_name='CNPJ Monitorado',
    )

    # Identificação
    chave_acesso = models.CharField(
        max_length=100,
        db_index=True,
        verbose_name='Chave de Acesso',
    )
    nsu = models.CharField(
        max_length=20,
        db_index=True,
        verbose_name='NSU',
        blank=True,
        default='',
    )
    tipo_documento = models.CharField(
        max_length=10,
        choices=TIPO_DOCUMENTO_CHOICES,
        default='nfe',
        verbose_name='Tipo',
    )
    papel_empresa = models.CharField(
        max_length=20,
        choices=PAPEL_EMPRESA_CHOICES,
        default='destinatario',
        db_index=True,
        verbose_name='Papel da Empresa',
    )
    origem = models.CharField(
        max_length=10,
        choices=ORIGEM_CHOICES,
        default='sefaz',
        verbose_name='Origem',
    )

    # Emitente & Destinatário
    emitente_cnpj = models.CharField(max_length=14, blank=True, default='', verbose_name='CNPJ Emitente')
    emitente_nome = models.CharField(max_length=300, blank=True, default='', verbose_name='Nome Emitente')
    emitente_ie = models.CharField(max_length=20, blank=True, default='', verbose_name='IE Emitente')
    destinatario_cnpj = models.CharField(max_length=14, blank=True, default='', verbose_name='CNPJ Destinatário')
    destinatario_nome = models.CharField(max_length=300, blank=True, default='', verbose_name='Nome Destinatário')

    # Dados do documento
    numero_nf = models.CharField(max_length=20, blank=True, default='', verbose_name='Nº Documento')
    serie = models.CharField(max_length=5, blank=True, default='', verbose_name='Série')
    data_emissao = models.DateTimeField(null=True, blank=True, verbose_name='Data Emissão')
    valor_total = models.DecimalField(
        max_digits=15,
        decimal_places=2,
        null=True,
        blank=True,
        verbose_name='Valor Total (R$)',
    )
    natureza_operacao = models.CharField(max_length=255, blank=True, default='', verbose_name='Natureza da Operação')
    situacao = models.CharField(max_length=20, blank=True, default='autorizada', verbose_name='Situação')
    protocolo_autorizacao = models.CharField(max_length=50, blank=True, default='', verbose_name='Protocolo')

    # Logística / Transporte (CT-e / MDF-e)
    modal_transporte = models.CharField(max_length=30, blank=True, default='', verbose_name='Modal')
    uf_origem = models.CharField(max_length=2, blank=True, default='', verbose_name='UF Origem')
    municipio_origem = models.CharField(max_length=120, blank=True, default='', verbose_name='Município Origem')
    uf_destino = models.CharField(max_length=2, blank=True, default='', verbose_name='UF Destino')
    municipio_destino = models.CharField(max_length=120, blank=True, default='', verbose_name='Município Destino')

    # Manifestação
    status_manifestacao = models.CharField(
        max_length=30,
        choices=STATUS_MANIFESTACAO_CHOICES,
        default='sem_manifestacao',
        db_index=True,
        verbose_name='Manifestação',
    )
    data_manifestacao = models.DateTimeField(null=True, blank=True, verbose_name='Data da Manifestação')
    justificativa = models.TextField(blank=True, default='', verbose_name='Justificativa')

    # XML
    xml_resumo = models.TextField(blank=True, default='', verbose_name='XML Resumo')
    xml_completo = models.TextField(blank=True, default='', verbose_name='XML Completo')
    schema_tipo = models.CharField(max_length=100, blank=True, default='', verbose_name='Schema')
    arquivo_xml = models.FileField(
        upload_to='fiscal/xml/%Y/%m/',
        null=True,
        blank=True,
        verbose_name='Arquivo XML',
    )

    # CC-e
    chave_referencia = models.CharField(max_length=60, blank=True, default='', verbose_name='Chave de Referência')
    texto_correcao = models.TextField(blank=True, default='', verbose_name='Texto da Correção')

    # Observações internas
    observacoes = models.TextField(blank=True, default='', verbose_name='Observações Internas')

    # Controle
    criado_em = models.DateTimeField(auto_now_add=True, verbose_name='Importado em')
    atualizado_em = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')
    criado_por = models.ForeignKey(
        'auth.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='docs_fiscais_criados',
        verbose_name='Importado por',
    )

    class Meta:
        verbose_name = 'Documento Fiscal'
        verbose_name_plural = 'Documentos Fiscais'
        ordering = ['-data_emissao', '-nsu', '-id']
        constraints = [
            models.UniqueConstraint(fields=['organizacao', 'chave_acesso'], name='uniq_doc_org_chave'),
        ]
        permissions = [
            ('pode_manifestar', 'Pode realizar manifestação do destinatário'),
            ('pode_importar_xml', 'Pode importar XML manualmente'),
            ('pode_exportar', 'Pode exportar relatórios fiscais'),
        ]

    def __str__(self):
        return f'{self.get_tipo_documento_display()} {self.numero_nf_exibicao or self.chave_acesso[:20]} — {self.emitente_nome_exibicao or self.emitente_cnpj}'

    @property
    def badge_css(self):
        return self.STATUS_BADGES.get(self.status_manifestacao, ('bg-slate-100 text-slate-700', 'fas fa-question'))[0]

    @property
    def badge_icon(self):
        return self.STATUS_BADGES.get(self.status_manifestacao, ('bg-slate-100 text-slate-700', 'fas fa-question'))[1]

    @property
    def tipo_badge_css(self):
        return self.TIPO_BADGES.get(self.tipo_documento, ('bg-slate-100 text-slate-700', 'fas fa-file'))[0]

    @property
    def tipo_badge_icon(self):
        return self.TIPO_BADGES.get(self.tipo_documento, ('bg-slate-100 text-slate-700', 'fas fa-file'))[1]

    @property
    def papel_badge_css(self):
        return self.PAPEL_BADGES.get(self.papel_empresa, ('bg-slate-100 text-slate-700', 'Outro'))[0]

    @property
    def papel_badge_label(self):
        return self.PAPEL_BADGES.get(self.papel_empresa, ('bg-slate-100 text-slate-700', 'Outro'))[1]

    @property
    def cnpj_formatado(self):
        c = re.sub(r'\D', '', self.emitente_cnpj or '')
        if len(c) == 14:
            return f'{c[:2]}.{c[2:5]}.{c[5:8]}/{c[8:12]}-{c[12:]}'
        return self.emitente_cnpj or ''

    @property
    def chave_formatada(self):
        c = self.chave_acesso or ''
        return ' '.join(c[i:i + 4] for i in range(0, len(c), 4))

    @property
    def numero_nf_exibicao(self) -> str:
        if self.numero_nf and self.numero_nf.strip():
            return self.numero_nf.strip()
        if self.chave_acesso and len(self.chave_acesso) >= 44 and self.chave_acesso[:44].isdigit():
            num = self.chave_acesso[25:34].lstrip('0')
            if num:
                return num
        return ''

    @property
    def emitente_nome_exibicao(self) -> str:
        if is_nome_valido(self.emitente_nome):
            return self.emitente_nome.strip()

        cnpj_clean = re.sub(r'\D', '', self.emitente_cnpj or '')
        if cnpj_clean and self.organizacao_id:
            outro = (
                DocumentoFiscalEntrada.objects.filter(
                    organizacao_id=self.organizacao_id,
                    emitente_cnpj=cnpj_clean,
                )
                .exclude(id=self.id or 0)
                .exclude(emitente_nome__in=['', '—', '-'])
                .values_list('emitente_nome', flat=True)
                .first()
            )
            if outro and is_nome_valido(outro):
                return outro.strip()
        return ''

    def save(self, *args, **kwargs):
        self.emitente_cnpj = re.sub(r'\D', '', self.emitente_cnpj or '')[:14]
        self.destinatario_cnpj = re.sub(r'\D', '', self.destinatario_cnpj or '')[:14]

        if (not self.numero_nf or not self.numero_nf.strip()) and self.chave_acesso and len(self.chave_acesso) >= 44 and self.chave_acesso[:44].isdigit():
            num = self.chave_acesso[25:34].lstrip('0')
            ser = self.chave_acesso[22:25].lstrip('0')
            if num:
                self.numero_nf = num
            if ser and not self.serie:
                self.serie = ser or '1'

        if not is_nome_valido(self.emitente_nome) and self.organizacao_id:
            nome_valid = self.emitente_nome_exibicao
            if is_nome_valido(nome_valid):
                self.emitente_nome = nome_valid

        super().save(*args, **kwargs)

    def _carregar_xml_texto(self) -> str:
        xml_data = self.xml_completo or self.xml_resumo
        if not xml_data and self.arquivo_xml:
            try:
                with self.arquivo_xml.open('r') as f:
                    xml_data = f.read()
            except Exception:
                pass
        return xml_data or ''

    def extrair_e_atualizar_valor_total(self):
        """Extrai o valor total a partir do XML salvo quando o campo ainda estiver nulo."""
        if self.valor_total is not None:
            return self.valor_total
        xml_data = self._carregar_xml_texto()
        if not xml_data:
            return None
        val = self._extrair_valor_de_xml_str(xml_data)
        if val is not None:
            self.valor_total = val
            self.save(update_fields=['valor_total'])
            return val
        return None

    def _extrair_valor_de_xml_str(self, xml_str: str):
        from .parsers import strip_namespaces

        try:
            root = strip_namespaces(xml_str)
        except Exception:
            root = None

        if root is not None:
            candidate_tags = [
                './/vNFSe', './/vServ', './/vServPrest/vServ', './/valores/vServ',
                './/vBC', './/vLiq', './/vLiqNFSe', './/vLqd', './/vServBruto',
                './/ValorServicos', './/ValorTotalNota', './/Servico/Valores/ValorServicos',
                './/vTotalNota', './/vNF', './/vTPrest', './/vCarga',
            ]
            for tag in candidate_tags:
                val_text = root.findtext(tag)
                if val_text and val_text.strip():
                    try:
                        raw_val = val_text.strip()
                        str_clean = raw_val.replace('.', '').replace(',', '.') if ',' in raw_val else raw_val
                        dec = Decimal(str_clean)
                        if dec > 0:
                            return dec
                    except Exception:
                        continue

        html_pattern = (
            r'<span>\s*(?:Valor do Servi[cç]o|Pre[cç]o do Servi[cç]o|Pre[cç]o\s+Servi[cç]o|'
            r'Valor\s+Total|Base de C[aá]lculo)\s*</span>\s*</label>[\s\S]*?'
            r'<span[^>]*class="[^"]*texto[^"]*"[^>]*>(.*?)</span>'
        )
        m = re.search(html_pattern, xml_str, re.IGNORECASE)
        if m:
            val_text = re.sub(r'<[^>]+>', ' ', m.group(1)).strip()
            val_clean = val_text.replace('R$', '').replace('.', '').replace(',', '.').strip()
            try:
                dec = Decimal(val_clean)
                if dec > 0:
                    return dec
            except Exception:
                pass
        return None

    def extrair_itens_detalhados(self) -> list[dict]:
        """Extrai lista estruturada de produtos/serviços do XML (NF-e, NFC-e, NFS-e, CT-e)."""
        from .parsers import strip_namespaces

        xml_data = self._carregar_xml_texto()
        itens = []

        if xml_data:
            try:
                root = strip_namespaces(xml_data)

                def _to_float(v):
                    try:
                        return float(v) if v else None
                    except (ValueError, TypeError):
                        return None

                for det in root.findall('.//det'):
                    prod = det.find('prod')
                    if prod is not None:
                        x_prod = (prod.findtext('xProd') or '').strip()
                        if x_prod:
                            itens.append({
                                'nome': x_prod,
                                'codigo': (prod.findtext('cProd') or '').strip(),
                                'quantidade': _to_float(prod.findtext('qCom')),
                                'valor_total': _to_float(prod.findtext('vProd')),
                                'valor_unitario': _to_float(prod.findtext('vUnCom')),
                                'ncm': (prod.findtext('NCM') or '').strip(),
                                'info_adicional': (det.findtext('infAdProd') or '').strip(),
                            })

                if not itens:
                    for el in root.findall('.//xProd'):
                        if el.text and el.text.strip():
                            itens.append({
                                'nome': el.text.strip(),
                                'codigo': '',
                                'quantidade': None,
                                'valor_total': None,
                                'valor_unitario': None,
                                'ncm': '',
                                'info_adicional': '',
                            })

                if not itens:
                    for tag in ['.//Discriminacao', './/xServ', './/xTribNac', './/xDescServ']:
                        for el in root.findall(tag):
                            if el.text and el.text.strip():
                                txt = ' '.join(el.text.strip().split())
                                itens.append({
                                    'nome': txt,
                                    'codigo': '',
                                    'quantidade': None,
                                    'valor_total': float(self.valor_total) if self.valor_total else None,
                                    'valor_unitario': float(self.valor_total) if self.valor_total else None,
                                    'ncm': '',
                                    'info_adicional': '',
                                })

                if not itens:
                    for tag in ['.//proPred', './/prodPred', './/xOutFat', './/natOp', './/xNatOp']:
                        el = root.find(tag)
                        if el is not None and el.text and el.text.strip():
                            itens.append({
                                'nome': el.text.strip(),
                                'codigo': '',
                                'quantidade': None,
                                'valor_total': float(self.valor_total) if self.valor_total else None,
                                'valor_unitario': float(self.valor_total) if self.valor_total else None,
                                'ncm': '',
                                'info_adicional': '',
                            })
                            break
            except Exception:
                pass

        if not itens and self.natureza_operacao and self.natureza_operacao.strip():
            itens.append({
                'nome': self.natureza_operacao.strip(),
                'codigo': '',
                'quantidade': None,
                'valor_total': float(self.valor_total) if self.valor_total else None,
                'valor_unitario': float(self.valor_total) if self.valor_total else None,
                'ncm': '',
                'info_adicional': '',
            })

        return itens

    def extrair_descricao_itens(self) -> str:
        itens = self.extrair_itens_detalhados()
        if itens:
            nomes = [it['nome'] for it in itens if it.get('nome')]
            if nomes:
                if len(nomes) <= 4:
                    return '; '.join(nomes)
                return '; '.join(nomes[:4]) + f' (+{len(nomes) - 4} itens)'
        if self.natureza_operacao and self.natureza_operacao.strip():
            return self.natureza_operacao.strip()
        return f'{self.get_tipo_documento_display()} Nº {self.numero_nf_exibicao} - {self.emitente_nome_exibicao}'

    def extrair_resumo_estruturado(self) -> dict:
        """Extrai resumo específico conforme o tipo de documento (NF-e, NFS-e, CT-e, MDF-e, CC-e, Resumo)."""
        from .parsers import strip_namespaces

        categorias = {
            'nfe': 'Nota Fiscal Eletrônica de Produtos (NF-e)',
            'nfce': 'Nota Fiscal de Consumidor Eletrônica (NFC-e)',
            'nfse': 'Nota Fiscal de Serviços Eletrônica (NFS-e)',
            'cte': 'Conhecimento de Transporte Eletrônico (CT-e)',
            'mdfe': 'Manifesto Eletrônico de Documentos Fiscais (MDF-e)',
            'cce': 'Carta de Correção Eletrônica (CC-e)',
            'evento': 'Evento Fiscal SEFAZ',
            'resumo': 'Resumo Prévio SEFAZ (Aguardando Ciência)',
        }
        labels_emit = {
            'nfse': 'Prestador do Serviço',
            'cte': 'Transportadora Emitente',
            'mdfe': 'Emitente do Manifesto',
        }
        labels_dest = {
            'nfse': 'Tomador do Serviço',
            'cte': 'Tomador / Destinatário',
            'mdfe': 'Destinatário',
        }

        resumo = {
            'categoria_titulo': categorias.get(self.tipo_documento, self.get_tipo_documento_display()),
            'label_emitente': labels_emit.get(self.tipo_documento, 'Fornecedor / Emitente'),
            'label_destinatario': labels_dest.get(self.tipo_documento, 'Destinatário'),
            'tem_xml_completo': bool(self.xml_completo),
            'rota': (
                f'{self.municipio_origem}/{self.uf_origem} → {self.municipio_destino}/{self.uf_destino}'
                if (self.uf_origem or self.uf_destino)
                else ''
            ),
            'valor_produtos': None,
            'valor_frete': None,
            'valor_desconto': None,
            'valor_icms': None,
            'valor_ipi': None,
            'info_complementar': '',
            'discriminacao_servico': '',
            'valor_servicos': None,
            'valor_iss': None,
            'valor_liquido': None,
            'municipio_prestacao': '',
            'produto_predominante': '',
            'valor_carga': None,
        }

        xml_data = self._carregar_xml_texto()
        if not xml_data:
            return resumo

        def _dec(root, tags):
            for tag in tags:
                val = (root.findtext(tag) or '').strip()
                if val:
                    try:
                        cleaned = val.replace('.', '').replace(',', '.') if ',' in val else val
                        return Decimal(cleaned)
                    except Exception:
                        continue
            return None

        def _txt(root, tags):
            for tag in tags:
                val = (root.findtext(tag) or '').strip()
                if val:
                    return ' '.join(val.split())
            return ''

        try:
            root = strip_namespaces(xml_data)
        except Exception:
            return resumo

        if self.tipo_documento in ('nfe', 'nfce'):
            resumo['valor_produtos'] = _dec(root, ['.//ICMSTot/vProd', './/vProd'])
            resumo['valor_frete'] = _dec(root, ['.//ICMSTot/vFrete'])
            resumo['valor_desconto'] = _dec(root, ['.//ICMSTot/vDesc'])
            resumo['valor_icms'] = _dec(root, ['.//ICMSTot/vICMS'])
            resumo['valor_ipi'] = _dec(root, ['.//ICMSTot/vIPI'])
            resumo['info_complementar'] = _txt(root, ['.//infAdic/infCpl'])[:500]
        elif self.tipo_documento == 'nfse':
            resumo['discriminacao_servico'] = _txt(
                root,
                ['.//Discriminacao', './/xDescServ', './/xServ', './/xTribNac', './/DiscriminacaoServicos'],
            )[:800]
            resumo['valor_servicos'] = _dec(
                root, ['.//vServ', './/ValorServicos', './/vServPrest/vServ', './/ValorTotalNota']
            )
            resumo['valor_iss'] = _dec(root, ['.//vISSQN', './/vISS', './/ValorIss', './/vTotalRet'])
            resumo['valor_liquido'] = _dec(root, ['.//vLiq', './/vLiqNFSe', './/ValorLiquidoNfse'])
            resumo['municipio_prestacao'] = _txt(root, ['.//xLocPrestacao', './/MunicipioPrestacao', './/xMunIncid'])
        elif self.tipo_documento in ('cte', 'mdfe'):
            resumo['produto_predominante'] = _txt(root, ['.//proPred', './/prodPred'])
            resumo['valor_carga'] = _dec(root, ['.//vCarga'])

        return resumo


class LogConsultaSefaz(models.Model):
    """Registro de consultas e eventos realizados junto à SEFAZ / Portal NFS-e."""

    TIPO_CONSULTA_CHOICES = [
        ('dfe', 'DistribuicaoDFe'),
        ('nfse', 'NFS-e Nacional'),
        ('manifestacao', 'Manifestação'),
        ('download_xml', 'Download XML'),
    ]

    organizacao = models.ForeignKey(
        'core.Organizacao',
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='logs_sefaz',
    )
    configuracao = models.ForeignKey(
        ConfiguracaoFiscal,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='logs',
    )
    tipo_consulta = models.CharField(
        max_length=20,
        choices=TIPO_CONSULTA_CHOICES,
        default='dfe',
    )
    correlation_id = models.CharField(max_length=32, blank=True, default='')
    data_consulta = models.DateTimeField(auto_now_add=True, verbose_name='Data/Hora')
    nsu_inicial = models.CharField(max_length=20, blank=True, default='', verbose_name='NSU Inicial')
    nsu_final = models.CharField(max_length=20, blank=True, default='', verbose_name='NSU Final')
    max_nsu = models.CharField(max_length=20, blank=True, default='', verbose_name='Max NSU')
    codigo_retorno = models.CharField(max_length=10, blank=True, default='', verbose_name='cStat')
    mensagem_retorno = models.TextField(blank=True, default='', verbose_name='Mensagem')
    documentos_encontrados = models.IntegerField(default=0, verbose_name='Docs Encontrados')
    sucesso = models.BooleanField(default=False, verbose_name='Sucesso')

    class Meta:
        verbose_name = 'Log de Consulta SEFAZ'
        verbose_name_plural = 'Logs de Consultas SEFAZ'
        ordering = ['-data_consulta']

    def __str__(self):
        return f'{self.data_consulta:%d/%m/%Y %H:%M} — cStat: {self.codigo_retorno} ({self.documentos_encontrados} docs)'


def excluir_configuracao_completa(cfg: ConfiguracaoFiscal) -> int:
    """Remove o CNPJ/certificado e todos os documentos fiscais, XMLs em disco e logs vinculados."""
    from .accounting_export import _safe_segment

    docs_qs = DocumentoFiscalEntrada.objects.filter(organizacao_id=cfg.organizacao_id).filter(
        Q(configuracao=cfg)
        | (Q(configuracao__isnull=True) & (Q(destinatario_cnpj=cfg.cnpj) | Q(emitente_cnpj=cfg.cnpj)))
    )
    total_docs = docs_qs.count()

    for doc in docs_qs.exclude(arquivo_xml=''):
        try:
            doc.arquivo_xml.delete(save=False)
        except Exception:
            pass

    if cfg.organizacao_id:
        pasta_cnpj = (
            Path(settings.MEDIA_ROOT)
            / 'contabilidade'
            / _safe_segment(cfg.organizacao.slug)
            / _safe_segment(cfg.cnpj, fallback='empresa')
        )
        shutil.rmtree(pasta_cnpj, ignore_errors=True)

    outras_configs = ConfiguracaoFiscal.objects.filter(organizacao_id=cfg.organizacao_id).exclude(pk=cfg.pk).count()

    with transaction.atomic():
        docs_qs.delete()
        if outras_configs == 0:
            LogConsultaSefaz.objects.filter(organizacao_id=cfg.organizacao_id).filter(
                Q(configuracao=cfg) | Q(configuracao__isnull=True)
            ).delete()
        else:
            LogConsultaSefaz.objects.filter(organizacao_id=cfg.organizacao_id, configuracao=cfg).delete()
        cfg.delete()

    return total_docs
