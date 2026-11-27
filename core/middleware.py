"""
Middleware de Multi-Tenancy, Rastreamento (Correlation ID) e Verificação de Licença.
"""

import uuid

from django.conf import settings
from django.http import HttpResponseNotFound
from django.shortcuts import redirect
from django.urls import reverse

from .models import MembroOrganizacao


class TenantAndLicenseMiddleware:
    """
    1. Anexa `request.correlation_id` em toda requisição HTTP e retorna em `X-Correlation-ID`.
    2. Bloqueia `/gestao`, `/admin` e `/setup` fora do canal Tailscale quando `ENFORCE_SPLIT_ADMIN=True`.
    3. Impede que o superuser (Administrador da Plataforma) acesse rotas fiscais de clientes.
    4. Resolve `request.organizacao` e `request.membro_org` do usuário cliente autenticado.
    5. Protege rotas `/fiscal/` e `/minha-empresa/` exigindo sessão autenticada e licença válida.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.correlation_id = uuid.uuid4().hex[:12]
        request.organizacao = None
        request.membro_org = None
        request.licenca = None

        path = request.path or '/'

        # Segunda trava Split-Horizon: rotas de gestão só trafegam pela porta privada Tailscale
        if getattr(settings, 'ENFORCE_SPLIT_ADMIN', False):
            if path.startswith(('/gestao', '/admin', '/setup')):
                if request.headers.get('X-Admin-Channel') != 'tailscale':
                    return HttpResponseNotFound('Not Found')

        # Administrador da plataforma opera exclusivamente no Painel de Licenças
        if request.user.is_authenticated and request.user.is_superuser:
            if path.startswith((
                '/fiscal/',
                '/minha-empresa/',
                '/meu-perfil/',
                '/selecionar-organizacao/',
                '/licenca-bloqueada/',
            )):
                return redirect('core:gestao_dashboard')

        # Caminhos livres de verificação de tenant/licença
        is_public = (
            path.startswith('/static/')
            or path.startswith('/media/')
            or path in ('/healthz/', '/manifest.json', '/sw.js', '/favicon.ico')
            or path.startswith('/login')
            or path.startswith('/logout')
            or path.startswith('/setup')
            or path.startswith('/ativar-licenca')
            or path.startswith('/esqueci-senha')
            or path.startswith('/redefinir-senha')
            or path.startswith('/licenca-bloqueada')
        )

        if request.user.is_authenticated:
            self._resolver_organizacao(request)

        # Bloquear acesso ao módulo fiscal/empresa se não autenticado ou licença inválida
        if not is_public and (path.startswith('/fiscal/') or path.startswith('/minha-empresa/')):
            if not request.user.is_authenticated:
                return redirect(f"{reverse('core:login')}?next={path}")

            if not request.organizacao:
                return redirect('core:licenca_bloqueada')

            licenca = getattr(request.organizacao, 'licenca', None)
            request.licenca = licenca
            if not licenca or not licenca.esta_valida:
                return redirect('core:licenca_bloqueada')

        response = self.get_response(request)
        response['X-Correlation-ID'] = request.correlation_id
        return response

    @staticmethod
    def _resolver_organizacao(request):
        if request.user.is_superuser:
            if 'org_ativa_id' in request.session:
                request.session.pop('org_ativa_id', None)
            return

        org_id_sessao = request.session.get('org_ativa_id')
        if org_id_sessao:
            vinculo = (
                MembroOrganizacao.objects.select_related('organizacao', 'organizacao__licenca')
                .filter(usuario=request.user, organizacao_id=org_id_sessao, ativo=True, organizacao__ativo=True)
                .first()
            )
            if vinculo:
                request.membro_org = vinculo
                request.organizacao = vinculo.organizacao
                request.licenca = getattr(vinculo.organizacao, 'licenca', None)
                return

        vinculo = (
            MembroOrganizacao.objects.select_related('organizacao', 'organizacao__licenca')
            .filter(usuario=request.user, ativo=True, organizacao__ativo=True)
            .order_by('id')
            .first()
        )
        if vinculo:
            request.membro_org = vinculo
            request.organizacao = vinculo.organizacao
            request.licenca = getattr(vinculo.organizacao, 'licenca', None)
            request.session['org_ativa_id'] = vinculo.organizacao_id
