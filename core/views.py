"""
Views do núcleo comercial: Autenticação, Setup Inicial, White-Label, PWA,
Healthcheck e Painel Administrativo de Licenças (/gestao/).
"""

import base64
import logging
import re
import shutil
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, get_user_model, login, logout, update_session_auth_hash
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.contrib.auth.tokens import default_token_generator
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.mail import EmailMultiAlternatives
from django.core.validators import validate_email
from django.db import connection, transaction
from django.db.models import Count, Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.views import View

from .models import Licenca, MembroOrganizacao, Organizacao, gerar_chave_licenca

logger = logging.getLogger('core')
User = get_user_model()


def _url_publica_clientes(request) -> tuple[str, str]:
    """Retorna a URL de login público dos clientes (produção Cloudflare e fallback local)."""
    public_domain = (getattr(settings, 'PUBLIC_DOMAIN', '') or '').strip()
    if public_domain:
        prod_url = f'https://{public_domain}/login/'
    elif getattr(settings, 'ENFORCE_SPLIT_ADMIN', False):
        prod_url = 'https://SEU-DOMINIO-CLOUDFLARE/login/'
    else:
        prod_url = request.build_absolute_uri('/login/')
    local_url = 'http://localhost:8090/login/'
    return prod_url, local_url


def _client_ip(request) -> str:
    cf_ip = (request.headers.get('CF-Connecting-IP') or '').strip()
    if cf_ip:
        return cf_ip
    xff = (request.headers.get('X-Forwarded-For') or '').strip()
    if xff:
        return xff.split(',')[0].strip()
    return (request.META.get('REMOTE_ADDR') or 'unknown').strip()


def _validar_email_valido(email: str) -> bool:
    try:
        validate_email(email)
        return True
    except ValidationError:
        return False


def _enviar_email_redefinicao_senha(request, user) -> bool:
    """Envia link temporário (1h) de redefinição de senha via SMTP configurado."""
    if not user or not user.email or user.is_superuser or not user.is_active:
        return False

    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    public_domain = (getattr(settings, 'PUBLIC_DOMAIN', '') or '').strip()
    if public_domain:
        reset_url = f'https://{public_domain}/redefinir-senha/{uid}/{token}/'
    else:
        reset_url = request.build_absolute_uri(f'/redefinir-senha/{uid}/{token}/')

    corr_id = getattr(request, 'correlation_id', '')
    assunto = 'Monitor Fiscal — Redefinição de Senha'
    texto = (
        f'Olá, {user.username}.\n\n'
        'Recebemos uma solicitação para redefinir a senha da sua conta no Monitor Fiscal.\n'
        f'Acesse o link abaixo (válido por 1 hora) para cadastrar uma nova senha:\n\n{reset_url}\n\n'
        'Se você não solicitou esta alteração, ignore este e-mail com segurança.'
    )
    html = (
        '<div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto;color:#1e293b;">'
        '<h2 style="color:#1d4ed8;">Redefinição de Senha</h2>'
        f'<p>Olá, <strong>{user.username}</strong>.</p>'
        '<p>Recebemos uma solicitação para redefinir a senha de acesso da sua conta no <strong>Monitor Fiscal</strong>.</p>'
        f'<p style="margin:24px 0;"><a href="{reset_url}" '
        'style="background:#1d4ed8;color:#fff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:bold;">'
        'Definir Nova Senha</a></p>'
        '<p style="font-size:12px;color:#64748b;">Este link expira em 1 hora. Caso o botão não funcione, copie e cole este endereço no navegador:<br>'
        f'<span style="word-break:break-all;">{reset_url}</span></p>'
        '<p style="font-size:12px;color:#64748b;">Se você não solicitou esta alteração, ignore esta mensagem.</p>'
        '</div>'
    )

    try:
        msg = EmailMultiAlternatives(
            subject=assunto,
            body=texto,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user.email],
        )
        msg.attach_alternative(html, 'text/html')
        msg.send(fail_silently=False)
        logger.info(f'[{corr_id}] E-mail de redefinição enviado para user_id={user.pk}')
        return True
    except Exception as exc:
        logger.error(f'[{corr_id}] Falha ao enviar e-mail de redefinição (user_id={user.pk}): {exc}')
        return False


class SuperuserRequiredMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Restringe acesso ao painel comercial de licenças apenas ao proprietário (superuser)."""

    def test_func(self):
        return bool(self.request.user and self.request.user.is_superuser)


class HomeRedirectView(View):
    def get(self, request):
        if User.objects.count() == 0:
            if getattr(settings, 'ENFORCE_SPLIT_ADMIN', False) and request.headers.get('X-Admin-Channel') != 'tailscale':
                return redirect('core:login')
            return redirect('core:setup_inicial')
        if not request.user.is_authenticated:
            return redirect('core:login')
        if request.user.is_superuser:
            return redirect('core:gestao_dashboard')
        return redirect('fiscal:dashboard')


class SetupInicialView(View):
    """Assistente inicial web para criar a conta do administrador na primeira execução."""

    def get(self, request):
        if User.objects.count() > 0:
            return redirect('core:login')
        return render(request, 'core/setup_inicial.html')

    def post(self, request):
        if User.objects.count() > 0:
            return redirect('core:login')

        username = (request.POST.get('username') or '').strip()
        email = (request.POST.get('email') or '').strip()
        password = request.POST.get('password') or ''
        password_confirm = request.POST.get('password_confirm') or ''

        if not username or not password:
            messages.error(request, 'Informe usuário e senha para o administrador.')
            return render(request, 'core/setup_inicial.html')
        if len(password) < 6:
            messages.error(request, 'A senha deve ter no mínimo 6 caracteres.')
            return render(request, 'core/setup_inicial.html')
        if password != password_confirm:
            messages.error(request, 'As senhas informadas não conferem.')
            return render(request, 'core/setup_inicial.html')

        user = User.objects.create_superuser(
            username=username,
            email=email,
            password=password,
        )

        login(request, user)
        messages.success(
            request,
            'Conta de Administrador criada com sucesso! Cadastre seus clientes e emita licenças abaixo.',
        )
        return redirect('core:gestao_dashboard')


class LoginView(View):
    MAX_TENTATIVAS = 5
    BLOQUEIO_SEGUNDOS = 900

    @staticmethod
    def _client_ip(request) -> str:
        return _client_ip(request)

    def get(self, request):
        if User.objects.count() == 0:
            if not (getattr(settings, 'ENFORCE_SPLIT_ADMIN', False) and request.headers.get('X-Admin-Channel') != 'tailscale'):
                return redirect('core:setup_inicial')
        if request.user.is_authenticated:
            return redirect('core:home')
        return render(request, 'core/login.html', {'next': request.GET.get('next', '')})

    def post(self, request):
        from fiscal.models import ConfiguracaoFiscal

        username = (request.POST.get('username') or '').strip()
        password = request.POST.get('password') or ''
        next_url = request.POST.get('next') or request.GET.get('next') or ''

        ip = self._client_ip(request)
        key_ip = f'login_fail_ip:{ip}'
        key_user = f'login_fail_user:{username.lower()}' if username else ''

        falhas_ip = cache.get(key_ip, 0)
        falhas_user = cache.get(key_user, 0) if key_user else 0
        if falhas_ip >= self.MAX_TENTATIVAS or falhas_user >= self.MAX_TENTATIVAS:
            logger.warning(f'Login bloqueado por excesso de tentativas (ip={ip}, user={username})')
            messages.error(request, 'Muitas tentativas inválidas. Aguarde 15 minutos antes de tentar novamente.')
            return render(request, 'core/login.html', {'next': next_url, 'username': username}, status=429)

        auth_username = username
        if username:
            matched_user = User.objects.filter(username__iexact=username).first()
            if matched_user is None and '@' in username:
                email_matches = list(User.objects.filter(email__iexact=username)[:2])
                if len(email_matches) == 1:
                    matched_user = email_matches[0]
            if matched_user is not None:
                auth_username = matched_user.username

        user = authenticate(request, username=auth_username, password=password)
        if user is None:
            cache.set(key_ip, falhas_ip + 1, timeout=self.BLOQUEIO_SEGUNDOS)
            if key_user:
                cache.set(key_user, falhas_user + 1, timeout=self.BLOQUEIO_SEGUNDOS)
            messages.error(request, 'Usuário ou senha inválidos.')
            return render(request, 'core/login.html', {'next': next_url, 'username': username})

        if not user.is_active:
            messages.error(request, 'Esta conta de usuário está desativada.')
            return render(request, 'core/login.html', {'next': next_url, 'username': username})

        # Administrador nunca autentica pelo canal público dos clientes
        if user.is_superuser:
            if getattr(settings, 'ENFORCE_SPLIT_ADMIN', False) and request.headers.get('X-Admin-Channel') != 'tailscale':
                cache.set(key_ip, falhas_ip + 1, timeout=self.BLOQUEIO_SEGUNDOS)
                if key_user:
                    cache.set(key_user, falhas_user + 1, timeout=self.BLOQUEIO_SEGUNDOS)
                logger.warning(f'Tentativa de login de superuser bloqueada no canal público (ip={ip}, user={username})')
                messages.error(request, 'Usuário ou senha inválidos.')
                return render(request, 'core/login.html', {'next': next_url, 'username': username})

            if key_user:
                cache.delete(key_user)
            cache.delete(key_ip)
            login(request, user)
            request.session.pop('org_ativa_id', None)
            if next_url and next_url.startswith(('/gestao', '/admin')):
                return redirect(next_url)
            return redirect('core:gestao_dashboard')

        vinculo = (
            MembroOrganizacao.objects.select_related('organizacao', 'organizacao__licenca')
            .filter(usuario=user, ativo=True)
            .order_by('id')
            .first()
        )
        if not vinculo:
            messages.error(request, 'Este usuário não possui vínculo ativo com nenhuma empresa licenciada.')
            return render(request, 'core/login.html', {'next': next_url, 'username': username})

        if key_user:
            cache.delete(key_user)
        cache.delete(key_ip)

        login(request, user)
        request.session['org_ativa_id'] = vinculo.organizacao_id

        licenca = getattr(vinculo.organizacao, 'licenca', None)
        if not vinculo.organizacao.ativo or not licenca or not licenca.esta_valida:
            return redirect('core:licenca_bloqueada')

        if next_url and next_url.startswith(('/fiscal/', '/minha-empresa/')) and not next_url.startswith('//'):
            return redirect(next_url)

        if not ConfiguracaoFiscal.objects.filter(organizacao=vinculo.organizacao).exists():
            messages.info(
                request,
                'Bem-vindo! Envie o Certificado Digital A1 (.pfx ou .p12) da sua empresa para iniciar as consultas fiscais.',
            )
            return redirect('fiscal:configuracao')

        return redirect('fiscal:dashboard')


class AtivarLicencaView(View):
    """Permite à empresa cliente criar seu primeiro usuário usando a chave MF-XXXX fornecida pelo Administrador."""

    MAX_TENTATIVAS = 5
    BLOQUEIO_SEGUNDOS = 900

    def get(self, request):
        if request.user.is_authenticated:
            return redirect('core:home')
        return render(request, 'core/ativar_licenca.html', {
            'chave': (request.GET.get('chave') or '').strip().upper(),
        })

    def post(self, request):
        if request.user.is_authenticated:
            return redirect('core:home')

        ip = _client_ip(request)
        key_ip = f'ativar_licenca_fail_ip:{ip}'
        falhas_ip = cache.get(key_ip, 0)
        if falhas_ip >= self.MAX_TENTATIVAS:
            logger.warning(f'Ativação de licença bloqueada por excesso de tentativas (ip={ip})')
            messages.error(request, 'Muitas tentativas inválidas. Aguarde 15 minutos antes de tentar novamente.')
            return render(request, 'core/ativar_licenca.html', status=429)

        chave = (request.POST.get('chave') or '').strip().upper()
        username = (request.POST.get('username') or '').strip()
        email = (request.POST.get('email') or '').strip()
        password = request.POST.get('password') or ''
        password_confirm = request.POST.get('password_confirm') or ''
        ctx = {'chave': chave, 'username': username, 'email': email}

        licenca = Licenca.objects.select_related('organizacao').filter(chave=chave).first()
        if not licenca or not licenca.esta_valida or not licenca.organizacao.ativo:
            cache.set(key_ip, falhas_ip + 1, timeout=self.BLOQUEIO_SEGUNDOS)
            messages.error(request, 'Chave de licença inválida, expirada ou suspensa.')
            return render(request, 'core/ativar_licenca.html', ctx)

        if licenca.organizacao.membros.exists():
            messages.warning(
                request,
                'Esta licença já foi ativada e já possui usuário cadastrado. Entre com seu usuário e senha na tela de login.',
            )
            return render(request, 'core/ativar_licenca.html', ctx)

        if not username or not password:
            messages.error(request, 'Informe o usuário e a senha que deseja usar para acessar.')
            return render(request, 'core/ativar_licenca.html', ctx)
        if not email or not _validar_email_valido(email):
            messages.error(request, 'Informe um e-mail válido (necessário para redefinição de senha).')
            return render(request, 'core/ativar_licenca.html', ctx)
        if len(password) < 6:
            messages.error(request, 'A senha deve ter no mínimo 6 caracteres.')
            return render(request, 'core/ativar_licenca.html', ctx)
        if password != password_confirm:
            messages.error(request, 'As senhas informadas não conferem.')
            return render(request, 'core/ativar_licenca.html', ctx)
        if User.objects.filter(username__iexact=username).exists():
            messages.error(request, f'O nome de usuário "{username}" já está em uso. Escolha outro.')
            return render(request, 'core/ativar_licenca.html', ctx)
        if User.objects.filter(email__iexact=email).exists():
            messages.error(request, 'Este e-mail já está vinculado a outra conta. Use outro e-mail ou faça login.')
            return render(request, 'core/ativar_licenca.html', ctx)

        with transaction.atomic():
            u = User.objects.create_user(
                username=username,
                email=email,
                password=password,
            )
            MembroOrganizacao.objects.create(
                usuario=u,
                organizacao=licenca.organizacao,
                papel='admin',
                ativo=True,
            )

        cache.delete(key_ip)
        login(request, u)
        request.session['org_ativa_id'] = licenca.organizacao_id
        messages.success(
            request,
            f'Licença de "{licenca.organizacao.nome}" ativada! Agora envie o Certificado Digital A1 (.pfx / .p12) para começar.',
        )
        return redirect('fiscal:configuracao')


class EsqueciSenhaView(View):
    """Solicitação pública de link de redefinição de senha por e-mail ou usuário (anti-enumeração)."""

    MAX_TENTATIVAS = 5
    BLOQUEIO_SEGUNDOS = 900

    def get(self, request):
        return render(request, 'core/esqueci_senha.html')

    def post(self, request):
        identificador = (request.POST.get('identificador') or '').strip()
        ip = _client_ip(request)
        key_ip = f'reset_pwd_ip:{ip}'
        tentativas = cache.get(key_ip, 0)
        if tentativas >= self.MAX_TENTATIVAS:
            logger.warning(f'Solicitação de reset bloqueada por rate-limit (ip={ip})')
            messages.error(request, 'Muitas solicitações seguidas. Aguarde 15 minutos antes de tentar novamente.')
            return render(request, 'core/esqueci_senha.html', status=429)

        cache.set(key_ip, tentativas + 1, timeout=self.BLOQUEIO_SEGUNDOS)

        if identificador:
            user = User.objects.filter(username__iexact=identificador, is_active=True, is_superuser=False).first()
            if user is None and '@' in identificador:
                matches = list(User.objects.filter(email__iexact=identificador, is_active=True, is_superuser=False)[:2])
                if len(matches) == 1:
                    user = matches[0]
            if user and user.email:
                _enviar_email_redefinicao_senha(request, user)

        messages.success(
            request,
            'Se existir uma conta ativa com e-mail cadastrado para os dados informados, você receberá um link de redefinição em instantes.',
        )
        return redirect('core:login')


class RedefinirSenhaConfirmView(View):
    """Valida token enviado por e-mail e grava a nova senha do cliente."""

    @staticmethod
    def _resolver_usuario(uidb64: str):
        try:
            uid = force_str(urlsafe_base64_decode(uidb64))
            user = User.objects.filter(pk=uid, is_active=True, is_superuser=False).first()
            return user
        except Exception:
            return None

    def get(self, request, uidb64, token):
        user = self._resolver_usuario(uidb64)
        token_valido = bool(user and default_token_generator.check_token(user, token))
        return render(request, 'core/redefinir_senha_confirm.html', {
            'token_valido': token_valido,
            'usuario': user,
        })

    def post(self, request, uidb64, token):
        user = self._resolver_usuario(uidb64)
        if not user or not default_token_generator.check_token(user, token):
            return render(request, 'core/redefinir_senha_confirm.html', {'token_valido': False}, status=400)

        nova_senha = request.POST.get('password') or ''
        confirmar = request.POST.get('password_confirm') or ''
        if len(nova_senha) < 6:
            messages.error(request, 'A nova senha deve ter no mínimo 6 caracteres.')
            return render(request, 'core/redefinir_senha_confirm.html', {'token_valido': True, 'usuario': user})
        if nova_senha != confirmar:
            messages.error(request, 'As senhas informadas não conferem.')
            return render(request, 'core/redefinir_senha_confirm.html', {'token_valido': True, 'usuario': user})

        user.set_password(nova_senha)
        user.save(update_fields=['password'])
        cache.delete(f'login_fail_user:{user.username.lower()}')
        messages.success(request, 'Senha redefinida com sucesso! Já pode acessar sua conta.')
        return redirect('core:login')


class MeuPerfilView(LoginRequiredMixin, View):
    """Permite ao cliente cadastrar/atualizar seu e-mail de recuperação e alterar sua senha."""

    def get(self, request):
        if request.user.is_superuser:
            return redirect('core:gestao_dashboard')
        vinculos = MembroOrganizacao.objects.select_related('organizacao').filter(
            usuario=request.user, ativo=True, organizacao__ativo=True
        ).order_by('organizacao__nome')
        return render(request, 'core/meu_perfil.html', {'vinculos': vinculos})

    def post(self, request):
        if request.user.is_superuser:
            return redirect('core:gestao_dashboard')

        acao = request.POST.get('acao', 'email')
        user = request.user

        if acao == 'email':
            novo_email = (request.POST.get('email') or '').strip()
            if not novo_email or not _validar_email_valido(novo_email):
                messages.error(request, 'Informe um endereço de e-mail válido.')
                return redirect('core:meu_perfil')
            if User.objects.filter(email__iexact=novo_email).exclude(pk=user.pk).exists():
                messages.error(request, 'Este e-mail já está em uso por outra conta.')
                return redirect('core:meu_perfil')
            user.email = novo_email
            user.save(update_fields=['email'])
            messages.success(request, 'E-mail de recuperação salvo com sucesso!')
            return redirect('core:meu_perfil')

        if acao == 'senha':
            senha_atual = request.POST.get('senha_atual') or ''
            nova_senha = request.POST.get('nova_senha') or ''
            confirmar = request.POST.get('confirmar_senha') or ''
            if not user.check_password(senha_atual):
                messages.error(request, 'A senha atual informada está incorreta.')
                return redirect('core:meu_perfil')
            if len(nova_senha) < 6:
                messages.error(request, 'A nova senha deve ter no mínimo 6 caracteres.')
                return redirect('core:meu_perfil')
            if nova_senha != confirmar:
                messages.error(request, 'A confirmação da nova senha não confere.')
                return redirect('core:meu_perfil')
            user.set_password(nova_senha)
            user.save(update_fields=['password'])
            update_session_auth_hash(request, user)
            messages.success(request, 'Sua senha foi atualizada com sucesso!')
            return redirect('core:meu_perfil')

        return redirect('core:meu_perfil')


class LogoutView(View):
    def post(self, request):
        logout(request)
        messages.info(request, 'Sessão encerrada com segurança.')
        return redirect('core:login')

    def get(self, request):
        logout(request)
        return redirect('core:login')


class LicencaBloqueadaView(LoginRequiredMixin, View):
    def get(self, request):
        org = getattr(request, 'organizacao', None)
        licenca = getattr(org, 'licenca', None) if org else None
        if org and licenca and licenca.esta_valida:
            return redirect('fiscal:dashboard')
        return render(
            request,
            'core/licenca_bloqueada.html',
            {'org': org, 'licenca': licenca},
            status=403 if licenca else 200,
        )


class SelecionarOrganizacaoView(LoginRequiredMixin, View):
    def post(self, request, org_id):
        from fiscal.models import ConfiguracaoFiscal

        if request.user.is_superuser:
            return redirect('core:gestao_dashboard')
        vinculo = get_object_or_404(
            MembroOrganizacao,
            usuario=request.user,
            organizacao_id=org_id,
            ativo=True,
            organizacao__ativo=True,
        )
        org = vinculo.organizacao

        request.session['org_ativa_id'] = org.pk
        messages.success(request, f'Contexto alterado para: {org.nome}')
        if not ConfiguracaoFiscal.objects.filter(organizacao=org).exists():
            return redirect('fiscal:configuracao')
        return redirect('fiscal:dashboard')


class MinhaEmpresaWhiteLabelView(LoginRequiredMixin, View):
    """Configurações da empresa cliente, White-Label e resumo da licença."""

    ALLOWED_MIME = {
        'image/png': 'image/png',
        'image/jpeg': 'image/jpeg',
        'image/jpg': 'image/jpeg',
        'image/webp': 'image/webp',
    }

    def get(self, request):
        org = getattr(request, 'organizacao', None)
        if not org:
            return redirect('core:gestao_dashboard' if request.user.is_superuser else 'core:licenca_bloqueada')

        licenca = getattr(org, 'licenca', None)
        membros = org.membros.select_related('usuario').order_by('usuario__username')
        pode_editar = request.user.is_superuser or (
            getattr(request, 'membro_org', None) and request.membro_org.papel == 'admin'
        )
        return render(request, 'core/minha_empresa.html', {
            'org': org,
            'licenca': licenca,
            'membros': membros,
            'pode_editar': pode_editar,
        })

    def post(self, request):
        org = getattr(request, 'organizacao', None)
        if not org:
            return redirect('core:licenca_bloqueada')

        pode_editar = request.user.is_superuser or (
            getattr(request, 'membro_org', None) and request.membro_org.papel == 'admin'
        )
        if not pode_editar:
            messages.error(request, 'Apenas administradores da empresa podem alterar essas configurações.')
            return redirect('core:minha_empresa')

        org.nome = (request.POST.get('nome') or org.nome).strip()
        org.nome_exibicao = (request.POST.get('nome_exibicao') or '').strip()
        org.subtitulo_exibicao = (request.POST.get('subtitulo_exibicao') or '').strip()
        cor = (request.POST.get('cor_primaria') or '#1d4ed8').strip()
        if re.match(r'^#[0-9a-fA-F]{6}$', cor):
            org.cor_primaria = cor
        org.auto_exportar_xml = request.POST.get('auto_exportar_xml') == 'on'

        if request.POST.get('remover_logo') == 'on':
            org.logo_data_uri = ''

        logo_file = request.FILES.get('logo')
        if logo_file:
            if logo_file.size > 512 * 1024:
                messages.error(request, 'O logotipo deve ter no máximo 512 KB.')
                return redirect('core:minha_empresa')
            mime = self.ALLOWED_MIME.get((logo_file.content_type or '').lower())
            if not mime:
                messages.error(request, 'Formato de logotipo inválido. Envie PNG, JPG ou WebP.')
                return redirect('core:minha_empresa')
            raw_logo = logo_file.read()
            magic_ok = (
                (mime == 'image/png' and raw_logo.startswith(b'\x89PNG\r\n\x1a\n'))
                or (mime == 'image/jpeg' and raw_logo.startswith(b'\xff\xd8\xff'))
                or (mime == 'image/webp' and len(raw_logo) >= 12 and raw_logo[:4] == b'RIFF' and raw_logo[8:12] == b'WEBP')
            )
            if not magic_ok:
                messages.error(request, 'Arquivo de logotipo corrompido ou assinatura binária inválida.')
                return redirect('core:minha_empresa')
            b64 = base64.b64encode(raw_logo).decode('ascii')
            org.logo_data_uri = f'data:{mime};base64,{b64}'

        org.save()
        messages.success(request, 'Personalização White-Label e preferências salvas com sucesso!')
        return redirect('core:minha_empresa')


# ===========================================================================
# PWA & Healthcheck
# ===========================================================================
class PWAManifestView(View):
    def get(self, request):
        org = getattr(request, 'organizacao', None)
        nome = (org.nome_exibicao if org and org.nome_exibicao else '') or 'Monitor Fiscal'
        cor = (org.cor_primaria if org and org.cor_primaria else '#1d4ed8')

        svg_icon = (
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 192 192'>"
            f"<rect width='192' height='192' rx='36' fill='{cor}'/>"
            "<path d='M54 42h56l28 28v80a10 10 0 0 1-10 10H54a10 10 0 0 1-10-10V52a10 10 0 0 1 10-10z' fill='#ffffff' fill-opacity='0.95'/>"
            "<path d='M110 42v28h28' fill='none' stroke='#cbd5e1' stroke-width='4'/>"
            f"<rect x='62' y='92' width='60' height='10' rx='5' fill='{cor}'/>"
            f"<rect x='62' y='114' width='44' height='10' rx='5' fill='{cor}' fill-opacity='0.7'/>"
            "</svg>"
        )
        icon_uri = 'data:image/svg+xml;base64,' + base64.b64encode(svg_icon.encode('utf-8')).decode('ascii')

        manifest = {
            'name': nome,
            'short_name': nome[:16],
            'description': 'Gestão automatizada de documentos fiscais eletrônicos (NF-e, CT-e, MDF-e, NFS-e).',
            'start_url': '/fiscal/',
            'scope': '/',
            'display': 'standalone',
            'background_color': '#f8fafc',
            'theme_color': cor,
            'icons': [
                {'src': icon_uri, 'sizes': '192x192', 'type': 'image/svg+xml', 'purpose': 'any maskable'},
                {'src': icon_uri, 'sizes': '512x512', 'type': 'image/svg+xml', 'purpose': 'any maskable'},
            ],
        }
        return JsonResponse(manifest)


class PWAServiceWorkerView(View):
    def get(self, request):
        sw_js = """
self.addEventListener('install', (event) => {
  self.skipWaiting();
});
self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener('fetch', (event) => {
  // Pass-through para manter dados fiscais sempre atualizados do servidor
  event.respondWith(fetch(event.request));
});
""".strip()
        return HttpResponse(sw_js, content_type='application/javascript')


class HealthcheckView(View):
    def get(self, request):
        try:
            with connection.cursor() as cursor:
                cursor.execute('SELECT 1')
                cursor.fetchone()
            return JsonResponse({'status': 'ok', 'database': 'ok', 'version': '2.0.0'})
        except Exception as exc:
            logger.error(f'Healthcheck falhou: {exc}')
            return JsonResponse({'status': 'error', 'database': 'unavailable'}, status=503)


# ===========================================================================
# Painel Comercial de Licenças (/gestao/) — Exclusivo do Proprietário
# ===========================================================================
class GestaoDashboardView(SuperuserRequiredMixin, View):
    def get(self, request):
        busca = (request.GET.get('q') or '').strip()
        filtro_status = request.GET.get('status', 'todos')

        orgs_qs = Organizacao.objects.select_related('licenca').annotate(
            total_cnpjs=Count('configuracoes_fiscais', distinct=True),
            total_usuarios=Count('membros', distinct=True),
        )

        if busca:
            orgs_qs = orgs_qs.filter(
                Q(nome__icontains=busca)
                | Q(documento__icontains=busca)
                | Q(email_contato__icontains=busca)
                | Q(licenca__chave__icontains=busca)
            )

        orgs = list(orgs_qs.order_by('-criado_em'))

        if filtro_status != 'todos':
            orgs = [
                o for o in orgs
                if getattr(o, 'licenca', None) and o.licenca.status_efetivo == filtro_status
            ]

        todas_licencas = list(Licenca.objects.select_related('organizacao').all())
        ativas = sum(1 for l in todas_licencas if l.esta_valida)
        suspensas_revogadas = sum(1 for l in todas_licencas if l.status_efetivo in ('suspensa', 'revogada'))
        expiradas = sum(1 for l in todas_licencas if l.status_efetivo == 'expirada')
        vencendo_breve = sum(
            1 for l in todas_licencas
            if l.esta_valida and l.dias_restantes is not None and 0 <= l.dias_restantes <= 15
        )

        url_clientes, url_clientes_local = _url_publica_clientes(request)

        return render(request, 'core/gestao_dashboard.html', {
            'organizacoes': orgs,
            'filtro_busca': busca,
            'filtro_status': filtro_status,
            'url_clientes': url_clientes,
            'url_clientes_local': url_clientes_local,
            'metrics': {
                'total_clientes': len(todas_licencas),
                'licencas_ativas': ativas,
                'vencendo_breve': vencendo_breve,
                'bloqueadas': suspensas_revogadas + expiradas,
            },
        })


class GestaoClienteCreateView(SuperuserRequiredMixin, View):
    @staticmethod
    def _render_form(request):
        usuarios_existentes = User.objects.filter(is_superuser=False, is_active=True).order_by('username')
        return render(request, 'core/gestao_cliente_form.html', {
            'planos': Licenca.PLANO_CHOICES,
            'statuses': Licenca.STATUS_CHOICES,
            'sugestao_expiracao': (timezone.localdate() + timedelta(days=365)).isoformat(),
            'usuarios_existentes': usuarios_existentes,
        })

    def get(self, request):
        return self._render_form(request)

    def post(self, request):
        nome = (request.POST.get('nome') or '').strip()
        documento = re.sub(r'\D', '', request.POST.get('documento') or '')
        email_contato = (request.POST.get('email_contato') or '').strip()
        telefone = (request.POST.get('telefone') or '').strip()

        plano = request.POST.get('plano', 'profissional')
        status = request.POST.get('status', 'ativa')
        max_cnpjs = max(1, int(request.POST.get('max_cnpjs') or 1))
        max_usuarios = max(1, int(request.POST.get('max_usuarios') or 5))
        data_exp_str = (request.POST.get('data_expiracao') or '').strip()
        observacoes = (request.POST.get('observacoes_admin') or '').strip()

        usuario_existente_id = (request.POST.get('usuario_existente_id') or '').strip()
        username = (request.POST.get('username') or '').strip()
        user_email = (request.POST.get('user_email') or email_contato).strip()
        user_password = request.POST.get('user_password') or ''

        if not nome:
            messages.error(request, 'Informe o nome ou razão social do cliente.')
            return self._render_form(request)

        usuario_existente = None
        if usuario_existente_id:
            usuario_existente = User.objects.filter(pk=usuario_existente_id, is_superuser=False).first()
            if not usuario_existente:
                messages.error(request, 'Usuário existente selecionado não foi encontrado.')
                return self._render_form(request)
        elif username and user_password:
            if User.objects.filter(username__iexact=username).exists():
                messages.error(request, f'O usuário "{username}" já existe. Selecione-o na lista de usuários existentes para vinculá-lo.')
                return self._render_form(request)
            if not user_email or not _validar_email_valido(user_email):
                messages.error(request, 'Informe um e-mail válido para o usuário inicial (necessário para recuperação de senha).')
                return self._render_form(request)
            if User.objects.filter(email__iexact=user_email).exists():
                messages.error(request, f'O e-mail "{user_email}" já está em uso por outra conta.')
                return self._render_form(request)

        data_exp = None
        if data_exp_str:
            try:
                data_exp = timezone.datetime.fromisoformat(data_exp_str).date()
            except ValueError:
                messages.error(request, 'Data de expiração inválida.')
                return self._render_form(request)

        with transaction.atomic():
            org = Organizacao.objects.create(
                nome=nome,
                documento=documento,
                email_contato=email_contato,
                telefone=telefone,
                nome_exibicao=nome,
                ativo=True,
            )
            licenca = Licenca.objects.create(
                organizacao=org,
                plano=plano,
                status=status,
                max_cnpjs=max_cnpjs,
                max_usuarios=max_usuarios,
                data_expiracao=data_exp,
                consulta_automatica_habilitada=request.POST.get('consulta_automatica_habilitada') == 'on',
                manifestacao_habilitada=request.POST.get('manifestacao_habilitada') == 'on',
                observacoes_admin=observacoes,
            )

            if usuario_existente:
                MembroOrganizacao.objects.create(
                    usuario=usuario_existente,
                    organizacao=org,
                    papel='admin',
                    ativo=True,
                )
            elif username and user_password:
                cliente_user = User.objects.create_user(
                    username=username,
                    email=user_email,
                    password=user_password,
                )
                MembroOrganizacao.objects.create(
                    usuario=cliente_user,
                    organizacao=org,
                    papel='admin',
                    ativo=True,
                )

        messages.success(request, f'Cliente "{org.nome}" criado com chave de licença {licenca.chave}!')
        return redirect('core:gestao_cliente_detail', pk=org.pk)


class GestaoClienteDetailView(SuperuserRequiredMixin, View):
    def get(self, request, pk):
        from fiscal.models import ConfiguracaoFiscal

        org = get_object_or_404(Organizacao.objects.select_related('licenca'), pk=pk)
        licenca = getattr(org, 'licenca', None)
        if not licenca:
            licenca = Licenca.objects.create(organizacao=org)

        membros = list(org.membros.select_related('usuario').order_by('usuario__username'))
        user_ids = [m.usuario_id for m in membros]
        outros_map: dict[int, list[str]] = {}
        if user_ids:
            outros_qs = MembroOrganizacao.objects.select_related('organizacao').filter(
                usuario_id__in=user_ids
            ).exclude(organizacao=org)
            for v in outros_qs:
                outros_map.setdefault(v.usuario_id, []).append(v.organizacao.nome)
        for m in membros:
            m.outras_empresas = outros_map.get(m.usuario_id, [])

        usuarios_disponiveis = list(
            User.objects.filter(is_superuser=False, is_active=True)
            .exclude(vinculos_organizacao__organizacao=org)
            .order_by('username')
        )

        total_cnpjs = ConfiguracaoFiscal.objects.filter(organizacao=org).count()
        url_clientes, url_clientes_local = _url_publica_clientes(request)
        url_ativacao = url_clientes.replace('/login/', f'/ativar-licenca/?chave={licenca.chave}')

        return render(request, 'core/gestao_cliente_detail.html', {
            'org': org,
            'licenca': licenca,
            'membros': membros,
            'usuarios_disponiveis': usuarios_disponiveis,
            'total_cnpjs': total_cnpjs,
            'url_clientes': url_clientes,
            'url_clientes_local': url_clientes_local,
            'url_ativacao': url_ativacao,
            'planos': Licenca.PLANO_CHOICES,
            'statuses': Licenca.STATUS_CHOICES,
            'papeis': MembroOrganizacao.PAPEL_CHOICES,
        })

    def post(self, request, pk):
        org = get_object_or_404(Organizacao.objects.select_related('licenca'), pk=pk)
        licenca, _ = Licenca.objects.get_or_create(organizacao=org)
        acao_form = request.POST.get('acao_form', 'salvar_licenca')

        if acao_form == 'adicionar_usuario':
            if org.membros.count() >= licenca.max_usuarios:
                messages.error(request, f'Limite de {licenca.max_usuarios} usuário(s) da licença atingido.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)

            username = (request.POST.get('novo_username') or '').strip()
            email = (request.POST.get('novo_email') or '').strip()
            senha = request.POST.get('nova_senha') or ''
            papel = request.POST.get('papel', 'admin')

            if not username or not senha:
                messages.error(request, 'Informe usuário e senha para criar acesso.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            if not email or not _validar_email_valido(email):
                messages.error(request, 'Informe um e-mail válido para permitir recuperação de senha.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            if User.objects.filter(username__iexact=username).exists():
                messages.error(request, f'Usuário "{username}" já existe. Use a opção "Vincular Usuário Existente".')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            if User.objects.filter(email__iexact=email).exists():
                messages.error(request, f'O e-mail "{email}" já pertence a outra conta. Use "Vincular Usuário Existente".')
                return redirect('core:gestao_cliente_detail', pk=org.pk)

            with transaction.atomic():
                u = User.objects.create_user(username=username, email=email, password=senha)
                MembroOrganizacao.objects.create(usuario=u, organizacao=org, papel=papel, ativo=True)

            messages.success(request, f'Usuário "{username}" criado e vinculado ao cliente.')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        if acao_form == 'vincular_usuario_existente':
            if org.membros.count() >= licenca.max_usuarios:
                messages.error(request, f'Limite de {licenca.max_usuarios} usuário(s) da licença atingido.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)

            usuario_id = request.POST.get('usuario_id')
            papel = request.POST.get('papel', 'admin')
            u = get_object_or_404(User, pk=usuario_id, is_superuser=False)
            MembroOrganizacao.objects.update_or_create(
                usuario=u,
                organizacao=org,
                defaults={'papel': papel, 'ativo': True},
            )
            messages.success(request, f'Usuário "{u.username}" vinculado à empresa "{org.nome}".')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        if acao_form == 'desvincular_usuario':
            membro_id = request.POST.get('membro_id')
            membro = get_object_or_404(MembroOrganizacao, pk=membro_id, organizacao=org)
            nome_u = membro.usuario.username
            membro.delete()
            messages.info(request, f'Usuário "{nome_u}" desvinculado desta empresa (conta preservada nas demais empresas).')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        if acao_form == 'atualizar_email_usuario':
            membro_id = request.POST.get('membro_id')
            novo_email = (request.POST.get('email_usuario') or '').strip()
            membro = get_object_or_404(MembroOrganizacao, pk=membro_id, organizacao=org)
            if not novo_email or not _validar_email_valido(novo_email):
                messages.error(request, 'Informe um e-mail válido.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            if User.objects.filter(email__iexact=novo_email).exclude(pk=membro.usuario_id).exists():
                messages.error(request, 'Este e-mail já está em uso por outro usuário.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            membro.usuario.email = novo_email
            membro.usuario.save(update_fields=['email'])
            messages.success(request, f'E-mail de "{membro.usuario.username}" atualizado.')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        if acao_form == 'enviar_reset_email':
            membro_id = request.POST.get('membro_id')
            membro = get_object_or_404(MembroOrganizacao, pk=membro_id, organizacao=org)
            if not membro.usuario.email:
                messages.error(request, f'"{membro.usuario.username}" ainda não possui e-mail cadastrado. Preencha o e-mail antes de enviar.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            if _enviar_email_redefinicao_senha(request, membro.usuario):
                messages.success(request, f'E-mail de redefinição de senha enviado para {membro.usuario.email}.')
            else:
                messages.error(request, 'Não foi possível enviar o e-mail SMTP. Verifique os logs do servidor.')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        if acao_form == 'toggle_usuario':
            membro_id = request.POST.get('membro_id')
            membro = get_object_or_404(MembroOrganizacao, pk=membro_id, organizacao=org)
            membro.ativo = not membro.ativo
            membro.save(update_fields=['ativo'])
            messages.success(request, f'Acesso de "{membro.usuario.username}" atualizado.')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        if acao_form == 'redefinir_senha':
            membro_id = request.POST.get('membro_id')
            nova_senha = request.POST.get('senha_redefinida') or ''
            membro = get_object_or_404(MembroOrganizacao, pk=membro_id, organizacao=org)
            if len(nova_senha) < 6:
                messages.error(request, 'A nova senha deve ter no mínimo 6 caracteres.')
                return redirect('core:gestao_cliente_detail', pk=org.pk)
            membro.usuario.set_password(nova_senha)
            membro.usuario.save(update_fields=['password'])
            messages.success(request, f'Senha de "{membro.usuario.username}" redefinida com sucesso.')
            return redirect('core:gestao_cliente_detail', pk=org.pk)

        # Atualizar dados comerciais da organização e licença
        org.nome = (request.POST.get('nome') or org.nome).strip()
        org.documento = re.sub(r'\D', '', request.POST.get('documento') or '')
        org.email_contato = (request.POST.get('email_contato') or '').strip()
        org.telefone = (request.POST.get('telefone') or '').strip()
        org.ativo = request.POST.get('org_ativo') == 'on'
        org.save()

        licenca.plano = request.POST.get('plano', licenca.plano)
        licenca.status = request.POST.get('status', licenca.status)
        licenca.max_cnpjs = max(1, int(request.POST.get('max_cnpjs') or licenca.max_cnpjs))
        licenca.max_usuarios = max(1, int(request.POST.get('max_usuarios') or licenca.max_usuarios))
        licenca.consulta_automatica_habilitada = request.POST.get('consulta_automatica_habilitada') == 'on'
        licenca.manifestacao_habilitada = request.POST.get('manifestacao_habilitada') == 'on'
        licenca.observacoes_admin = (request.POST.get('observacoes_admin') or '').strip()

        data_exp_str = (request.POST.get('data_expiracao') or '').strip()
        if data_exp_str:
            try:
                licenca.data_expiracao = timezone.datetime.fromisoformat(data_exp_str).date()
            except ValueError:
                messages.warning(request, 'Data de expiração ignorada (formato inválido).')
        else:
            licenca.data_expiracao = None

        licenca.save()
        messages.success(request, f'Dados comerciais e licença de "{org.nome}" atualizados!')
        return redirect('core:gestao_cliente_detail', pk=org.pk)


class GestaoLicencaActionView(SuperuserRequiredMixin, View):
    """Ações rápidas de 1 clique para autorizar, suspender, revogar ou renovar licenças."""

    def post(self, request, pk):
        org = get_object_or_404(Organizacao.objects.select_related('licenca'), pk=pk)
        licenca, _ = Licenca.objects.get_or_create(organizacao=org)
        acao = request.POST.get('acao', '')
        hoje = timezone.localdate()

        if acao == 'ativar':
            org.ativo = True
            org.save(update_fields=['ativo'])
            licenca.status = 'ativa'
            if licenca.data_expiracao and licenca.data_expiracao < hoje:
                licenca.data_expiracao = hoje + timedelta(days=30)
            licenca.save(update_fields=['status', 'data_expiracao', 'atualizado_em'])
            messages.success(request, f'Licença de "{org.nome}" ATIVADA.')
        elif acao == 'suspender':
            licenca.status = 'suspensa'
            licenca.save(update_fields=['status', 'atualizado_em'])
            messages.warning(request, f'Licença de "{org.nome}" SUSPENSA.')
        elif acao == 'revogar':
            licenca.status = 'revogada'
            licenca.save(update_fields=['status', 'atualizado_em'])
            messages.error(request, f'Licença de "{org.nome}" REVOGADA.')
        elif acao == 'renovar_30d':
            base = licenca.data_expiracao if (licenca.data_expiracao and licenca.data_expiracao >= hoje) else hoje
            licenca.data_expiracao = base + timedelta(days=30)
            licenca.status = 'ativa'
            licenca.save(update_fields=['data_expiracao', 'status', 'atualizado_em'])
            messages.success(request, f'Licença renovada até {licenca.data_expiracao:%d/%m/%Y}.')
        elif acao == 'renovar_1ano':
            base = licenca.data_expiracao if (licenca.data_expiracao and licenca.data_expiracao >= hoje) else hoje
            licenca.data_expiracao = base + timedelta(days=365)
            licenca.status = 'ativa'
            licenca.save(update_fields=['data_expiracao', 'status', 'atualizado_em'])
            messages.success(request, f'Licença renovada até {licenca.data_expiracao:%d/%m/%Y}.')
        elif acao == 'regenerar_chave':
            licenca.chave = gerar_chave_licenca()
            licenca.save(update_fields=['chave', 'atualizado_em'])
            messages.info(request, f'Nova chave gerada: {licenca.chave}')
        elif acao == 'excluir_cliente':
            from fiscal.accounting_export import _safe_segment
            from fiscal.models import DocumentoFiscalEntrada

            nome_org = org.nome
            for doc in DocumentoFiscalEntrada.objects.filter(organizacao=org).exclude(arquivo_xml=''):
                try:
                    doc.arquivo_xml.delete(save=False)
                except Exception:
                    pass
            shutil.rmtree(Path(settings.MEDIA_ROOT) / 'contabilidade' / _safe_segment(org.slug), ignore_errors=True)

            user_ids = list(
                MembroOrganizacao.objects.filter(organizacao=org).values_list('usuario_id', flat=True)
            )
            with transaction.atomic():
                org.delete()
                for uid in user_ids:
                    u = User.objects.filter(pk=uid, is_superuser=False).first()
                    if u and not MembroOrganizacao.objects.filter(usuario=u).exists():
                        u.delete()

            messages.success(request, f'Empresa "{nome_org}" e licença removidas com sucesso.')
            return redirect('core:gestao_dashboard')
        else:
            messages.error(request, 'Ação desconhecida.')

        next_url = request.POST.get('next')
        if next_url and next_url.startswith('/'):
            return redirect(next_url)
        return redirect('core:gestao_cliente_detail', pk=org.pk)
