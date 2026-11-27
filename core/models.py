"""
Modelos do núcleo comercial Multi-Tenant e Licenciamento.
"""

import secrets
import string

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.text import slugify


def gerar_chave_licenca() -> str:
    """Gera uma chave comercial no formato MF-XXXX-XXXX-XXXX-XXXX."""
    alfabeto = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    grupos = [
        ''.join(secrets.choice(alfabeto) for _ in range(4))
        for _ in range(4)
    ]
    return 'MF-' + '-'.join(grupos)


class Organizacao(models.Model):
    """
    Cliente / Tenant do sistema SaaS.
    Cada organização possui seus próprios CNPJs, certificados, documentos fiscais e identidade White-Label.
    """

    nome = models.CharField(max_length=200, verbose_name='Nome / Razão Social')
    slug = models.SlugField(max_length=120, unique=True, verbose_name='Identificador (Slug)')
    documento = models.CharField(
        max_length=18,
        blank=True,
        default='',
        verbose_name='CNPJ/CPF Principal',
    )
    email_contato = models.EmailField(blank=True, default='', verbose_name='E-mail de Contato')
    telefone = models.CharField(max_length=30, blank=True, default='', verbose_name='Telefone / WhatsApp')

    # White-Label
    nome_exibicao = models.CharField(
        max_length=120,
        blank=True,
        default='',
        verbose_name='Nome na Interface (White-Label)',
        help_text='Deixe em branco para usar "Monitor Fiscal"',
    )
    subtitulo_exibicao = models.CharField(
        max_length=120,
        blank=True,
        default='',
        verbose_name='Subtítulo na Interface',
    )
    cor_primaria = models.CharField(
        max_length=7,
        default='#1d4ed8',
        verbose_name='Cor Primária (Hex)',
    )
    logo_data_uri = models.TextField(
        blank=True,
        default='',
        verbose_name='Logo em Data URI',
    )

    # Preferências operacionais
    auto_exportar_xml = models.BooleanField(
        default=True,
        verbose_name='Organizar XMLs automaticamente por Ano/Mês/Tipo',
    )
    ativo = models.BooleanField(default=True, verbose_name='Cliente Ativo')
    criado_em = models.DateTimeField(auto_now_add=True)
    atualizado_em = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Organização (Cliente)'
        verbose_name_plural = 'Organizações (Clientes)'
        ordering = ['nome']

    def save(self, *args, **kwargs):
        if not self.slug:
            base = slugify(self.nome)[:100] or 'cliente'
            slug = base
            idx = 1
            while Organizacao.objects.filter(slug=slug).exclude(pk=self.pk).exists():
                idx += 1
                slug = f'{base}-{idx}'
            self.slug = slug
        if not self.cor_primaria or not self.cor_primaria.startswith('#') or len(self.cor_primaria) != 7:
            self.cor_primaria = '#1d4ed8'
        super().save(*args, **kwargs)

    def __str__(self):
        return self.nome


class Licenca(models.Model):
    """Licença comercial que controla acesso, cotas e vigência de uma Organização."""

    PLANO_CHOICES = [
        ('basico', 'Básico'),
        ('profissional', 'Profissional'),
        ('empresarial', 'Empresarial'),
        ('ilimitado', 'Ilimitado'),
    ]

    STATUS_CHOICES = [
        ('ativa', 'Ativa'),
        ('trial', 'Avaliação (Trial)'),
        ('suspensa', 'Suspensa'),
        ('revogada', 'Revogada'),
    ]

    STATUS_BADGES = {
        'ativa': 'bg-emerald-100 text-emerald-800 border-emerald-200',
        'trial': 'bg-sky-100 text-sky-800 border-sky-200',
        'suspensa': 'bg-amber-100 text-amber-800 border-amber-200',
        'revogada': 'bg-rose-100 text-rose-800 border-rose-200',
        'expirada': 'bg-slate-200 text-slate-700 border-slate-300',
    }

    organizacao = models.OneToOneField(
        Organizacao,
        on_delete=models.CASCADE,
        related_name='licenca',
        verbose_name='Organização',
    )
    chave = models.CharField(
        max_length=32,
        unique=True,
        default=gerar_chave_licenca,
        verbose_name='Chave da Licença',
    )
    plano = models.CharField(max_length=20, choices=PLANO_CHOICES, default='profissional', verbose_name='Plano')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='ativa', verbose_name='Status')
    max_cnpjs = models.PositiveIntegerField(default=1, verbose_name='Limite de CNPJs / Certificados')
    max_usuarios = models.PositiveIntegerField(default=5, verbose_name='Limite de Usuários')
    data_inicio = models.DateField(default=timezone.localdate, verbose_name='Início da Vigência')
    data_expiracao = models.DateField(null=True, blank=True, verbose_name='Data de Expiração')
    consulta_automatica_habilitada = models.BooleanField(default=True, verbose_name='Consulta Automática')
    manifestacao_habilitada = models.BooleanField(default=True, verbose_name='Manifestação do Destinatário')
    observacoes_admin = models.TextField(blank=True, default='', verbose_name='Observações Comerciais')
    atualizado_em = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Licença Comercial'
        verbose_name_plural = 'Licenças Comerciais'

    @property
    def status_efetivo(self) -> str:
        if not self.organizacao.ativo:
            return 'suspensa'
        if self.status in ('suspensa', 'revogada'):
            return self.status
        if self.data_expiracao and timezone.localdate() > self.data_expiracao:
            return 'expirada'
        return self.status

    @property
    def esta_valida(self) -> bool:
        return self.status_efetivo in ('ativa', 'trial')

    @property
    def dias_restantes(self):
        if not self.data_expiracao:
            return None
        return (self.data_expiracao - timezone.localdate()).days

    @property
    def badge_css(self) -> str:
        return self.STATUS_BADGES.get(self.status_efetivo, 'bg-slate-100 text-slate-700 border-slate-200')

    @property
    def label_efetivo(self) -> str:
        labels = {
            'ativa': 'Ativa',
            'trial': 'Avaliação',
            'suspensa': 'Suspensa',
            'revogada': 'Revogada',
            'expirada': 'Expirada',
        }
        return labels.get(self.status_efetivo, self.status_efetivo.capitalize())

    def __str__(self):
        return f'{self.organizacao.nome} — {self.chave} ({self.label_efetivo})'


class MembroOrganizacao(models.Model):
    """Vincula usuários Django às organizações com controle de papel."""

    PAPEL_CHOICES = [
        ('admin', 'Administrador da Empresa'),
        ('operador', 'Operador Fiscal'),
        ('leitura', 'Somente Leitura'),
    ]

    usuario = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='vinculos_organizacao',
    )
    organizacao = models.ForeignKey(
        Organizacao,
        on_delete=models.CASCADE,
        related_name='membros',
    )
    papel = models.CharField(max_length=20, choices=PAPEL_CHOICES, default='admin')
    ativo = models.BooleanField(default=True)
    criado_em = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Membro da Organização'
        verbose_name_plural = 'Membros das Organizações'
        unique_together = [('usuario', 'organizacao')]

    def __str__(self):
        return f'{self.usuario.username} @ {self.organizacao.nome} ({self.papel})'
