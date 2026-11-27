from datetime import datetime, timedelta, timezone as dt_timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12
from cryptography.x509.oid import NameOID
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.certs import CertificadoInvalidoError, inspecionar_certificado_pfx
from core.encryption import (
    decrypt_bytes,
    decrypt_value,
    encrypt_bytes,
    encrypt_value,
    generate_encryption_key,
)
from core.models import Licenca, MembroOrganizacao, Organizacao
from fiscal.models import ConfiguracaoFiscal, DocumentoFiscalEntrada

User = get_user_model()


def gerar_pfx_teste(
    common_name: str = 'EMPRESA TESTE LTDA:12345678000199',
    senha: str = 'segredo123',
    dias_validade: int = 365,
    dias_inicio: int = -1,
) -> bytes:
    """Gera um certificado PFX A1 autoassinado em memória para testes isolados."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(dt_timezone.utc)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'BR'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'EMPRESA TESTE LTDA'),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=dias_inicio))
        .not_valid_after(now + timedelta(days=dias_validade))
        .sign(key, hashes.SHA256())
    )
    return pkcs12.serialize_key_and_certificates(
        name=b'teste',
        key=key,
        cert=cert,
        cas=None,
        encryption_algorithm=BestAvailableEncryption(senha.encode('utf-8')),
    )


class EncryptionAndCertsTests(TestCase):
    def test_multifernet_key_rotation_and_bytes_encryption(self):
        k_old = generate_encryption_key()
        k_new = generate_encryption_key()

        with override_settings(ENCRYPTION_KEY=k_old):
            token_texto = encrypt_value('senha-pfx-antiga')
            token_bytes = encrypt_bytes(b'\x00\x01PFX_BINARIO')

        with override_settings(ENCRYPTION_KEY=f'{k_new},{k_old}'):
            self.assertEqual(decrypt_value(token_texto), 'senha-pfx-antiga')
            self.assertEqual(decrypt_bytes(token_bytes), b'\x00\x01PFX_BINARIO')
            novo_token = encrypt_value('senha-nova')
            self.assertEqual(decrypt_value(novo_token), 'senha-nova')

    def test_inspecionar_certificado_valido_senha_errada_e_expirado(self):
        pfx_ok = gerar_pfx_teste(common_name='ACME COMERCIO LTDA:12345678000199', senha='1234')
        info = inspecionar_certificado_pfx(pfx_ok, '1234')
        self.assertEqual(info['cnpj'], '12345678000199')
        self.assertEqual(info['razao_social'], 'ACME COMERCIO LTDA')
        self.assertFalse(info['expirado'])

        with self.assertRaises(CertificadoInvalidoError):
            inspecionar_certificado_pfx(pfx_ok, 'senha-errada')

        pfx_expirado = gerar_pfx_teste(dias_inicio=-30, dias_validade=-1, senha='1234')
        info_exp = inspecionar_certificado_pfx(pfx_expirado, '1234')
        self.assertTrue(info_exp['expirado'])


class SetupLicenseAndTenantIsolationTests(TestCase):
    def test_setup_inicial_cria_admin_sem_organizacao_e_bloqueia_reexecucao(self):
        resp = self.client.get(reverse('core:home'))
        self.assertRedirects(resp, reverse('core:setup_inicial'))

        resp = self.client.post(reverse('core:setup_inicial'), {
            'username': 'dono',
            'email': 'dono@plataforma.com',
            'password': 'Password123!',
            'password_confirm': 'Password123!',
        })
        self.assertRedirects(resp, reverse('core:gestao_dashboard'))
        self.assertTrue(User.objects.filter(username='dono', is_superuser=True).exists())
        self.assertEqual(Organizacao.objects.count(), 0)

        # Administrador nunca acessa módulos fiscais de clientes -> redireciona para /gestao/
        resp_fiscal = self.client.get(reverse('fiscal:dashboard'))
        self.assertRedirects(resp_fiscal, reverse('core:gestao_dashboard'))

        # Não deve permitir acessar /setup/ novamente após criado o primeiro usuário
        resp2 = self.client.get(reverse('core:setup_inicial'))
        self.assertEqual(resp2.status_code, 302)

    def test_cliente_ativa_licenca_primeiro_acesso_e_vai_para_certificado(self):
        admin_user = User.objects.create_superuser('owner', 'owner@test.com', 'OwnerPass123!')
        self.client.force_login(admin_user)

        # Administrador cria empresa cliente apenas com licença (sem usuário prévio)
        self.client.post(reverse('core:gestao_cliente_create'), {
            'nome': 'Cliente Beta Ltda',
            'documento': '11.222.333/0001-44',
            'email_contato': 'beta@cliente.com',
            'plano': 'profissional',
            'status': 'ativa',
            'max_cnpjs': '2',
            'max_usuarios': '5',
            'data_expiracao': (timezone.localdate() + timedelta(days=30)).isoformat(),
        })
        org_beta = Organizacao.objects.get(nome='Cliente Beta Ltda')
        chave = org_beta.licenca.chave
        self.client.logout()

        # Cliente acessa /ativar-licenca/ com a chave MF-... -> vai direto para cadastro de certificado
        resp_ativ = self.client.post(reverse('core:ativar_licenca'), {
            'chave': chave,
            'username': 'beta_user',
            'email': 'fiscal@beta.com',
            'password': 'BetaPass123!',
            'password_confirm': 'BetaPass123!',
        })
        self.assertRedirects(resp_ativ, reverse('fiscal:configuracao'))
        self.assertTrue(MembroOrganizacao.objects.filter(organizacao=org_beta, usuario__username='beta_user').exists())

        # Segunda tentativa de ativar a mesma chave por outro usuário é recusada
        self.client.logout()
        resp_dup = self.client.post(reverse('core:ativar_licenca'), {
            'chave': chave,
            'username': 'invasor',
            'password': 'BetaPass123!',
            'password_confirm': 'BetaPass123!',
        })
        self.assertEqual(resp_dup.status_code, 200)
        self.assertFalse(User.objects.filter(username='invasor').exists())

    def test_painel_licencas_cria_suspende_revoga_e_reativa_acesso(self):
        admin_user = User.objects.create_superuser('owner', 'owner@test.com', 'OwnerPass123!')
        self.client.force_login(admin_user)

        resp = self.client.post(reverse('core:gestao_cliente_create'), {
            'nome': 'Cliente Alfa Ltda',
            'documento': '98.765.432/0001-10',
            'email_contato': 'alfa@cliente.com',
            'plano': 'profissional',
            'status': 'ativa',
            'max_cnpjs': '2',
            'max_usuarios': '5',
            'data_expiracao': (timezone.localdate() + timedelta(days=30)).isoformat(),
            'consulta_automatica_habilitada': 'on',
            'manifestacao_habilitada': 'on',
            'username': 'alfa_admin',
            'user_password': 'AlfaPass123!',
        })
        org_alfa = Organizacao.objects.get(nome='Cliente Alfa Ltda')
        self.assertRedirects(resp, reverse('core:gestao_cliente_detail', kwargs={'pk': org_alfa.pk}))
        self.assertTrue(org_alfa.licenca.chave.startswith('MF-'))

        # Suspender licença como owner
        self.client.post(
            reverse('core:gestao_licenca_action', kwargs={'pk': org_alfa.pk}),
            {'acao': 'suspender'},
        )
        org_alfa.refresh_from_db()
        self.assertFalse(org_alfa.licenca.esta_valida)

        # Cliente Alfa tenta acessar /fiscal/ -> bloqueado
        self.client.logout()
        self.client.login(username='alfa_admin', password='AlfaPass123!')
        resp_blocked = self.client.get(reverse('fiscal:dashboard'))
        self.assertRedirects(resp_blocked, reverse('core:licenca_bloqueada'), target_status_code=403)

        # Reativar como owner e verificar liberação (sem certificado ainda -> redireciona para configuracao)
        self.client.force_login(admin_user)
        self.client.post(
            reverse('core:gestao_licenca_action', kwargs={'pk': org_alfa.pk}),
            {'acao': 'ativar'},
        )
        self.client.logout()
        r_login = self.client.post(reverse('core:login'), {
            'username': 'alfa_admin',
            'password': 'AlfaPass123!',
        })
        self.assertRedirects(r_login, reverse('fiscal:configuracao'))

        # Expirar data da licença -> bloqueia automaticamente
        org_alfa.licenca.data_expiracao = timezone.localdate() - timedelta(days=1)
        org_alfa.licenca.save(update_fields=['data_expiracao'])
        resp_exp = self.client.get(reverse('fiscal:dashboard'))
        self.assertRedirects(resp_exp, reverse('core:licenca_bloqueada'), target_status_code=403)

    def test_isolamento_estrito_entre_organizacoes_e_mesma_chave_acesso(self):
        org_a = Organizacao.objects.create(nome='Org A', documento='11111111000111')
        org_b = Organizacao.objects.create(nome='Org B', documento='22222222000122')
        Licenca.objects.create(organizacao=org_a, status='ativa')
        Licenca.objects.create(organizacao=org_b, status='ativa')

        user_a = User.objects.create_user('user_a', password='UserAPass123!')
        user_b = User.objects.create_user('user_b', password='UserBPass123!')
        MembroOrganizacao.objects.create(usuario=user_a, organizacao=org_a, papel='admin')
        MembroOrganizacao.objects.create(usuario=user_b, organizacao=org_b, papel='admin')

        chave_compartilhada = '35261112345678000199550010000001001000001001'
        doc_a = DocumentoFiscalEntrada.objects.create(
            organizacao=org_a,
            chave_acesso=chave_compartilhada,
            emitente_cnpj='12345678000199',
            emitente_nome='Fornecedor A',
            numero_nf='100',
        )
        doc_b = DocumentoFiscalEntrada.objects.create(
            organizacao=org_b,
            chave_acesso=chave_compartilhada,
            emitente_cnpj='12345678000199',
            emitente_nome='Fornecedor B Segredo',
            numero_nf='100',
        )
        ConfiguracaoFiscal.objects.create(organizacao=org_b, cnpj='22222222000122', razao_social='Org B')

        self.client.force_login(user_a)
        resp_detail_b = self.client.get(reverse('fiscal:documento_detail', kwargs={'pk': doc_b.pk}))
        self.assertEqual(resp_detail_b.status_code, 404)

        resp_list_a = self.client.get(reverse('fiscal:documento_list'))
        self.assertContains(resp_list_a, 'Fornecedor A')
        self.assertNotContains(resp_list_a, 'Fornecedor B Segredo')
        self.assertEqual(doc_a.chave_acesso, doc_b.chave_acesso)

    def test_healthz_pwa_e_whitelabel(self):
        org = Organizacao.objects.create(nome='Contabilidade Prime', nome_exibicao='Prime Fiscal', cor_primaria='#0f766e')
        Licenca.objects.create(organizacao=org, status='ativa')
        u = User.objects.create_user('prime_user', password='PrimePass123!')
        MembroOrganizacao.objects.create(usuario=u, organizacao=org, papel='admin')

        health = self.client.get(reverse('core:healthz'))
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()['status'], 'ok')

        self.client.force_login(u)
        manifest = self.client.get(reverse('core:pwa_manifest'))
        self.assertEqual(manifest.status_code, 200)
        self.assertEqual(manifest.json()['name'], 'Prime Fiscal')
        self.assertEqual(manifest.json()['theme_color'], '#0f766e')

        sw = self.client.get(reverse('core:pwa_sw'))
        self.assertEqual(sw.status_code, 200)

    def test_split_admin_rate_limit_login_e_magic_bytes_logo(self):
        from django.core.cache import cache
        from django.core.files.uploadedfile import SimpleUploadedFile

        cache.clear()
        org = Organizacao.objects.create(nome='Empresa Segura')
        Licenca.objects.create(organizacao=org, status='ativa')
        u = User.objects.create_user('sec_user', password='CorrectPassword123!')
        MembroOrganizacao.objects.create(usuario=u, organizacao=org, papel='admin')

        # 1. Split-Admin bloqueia /gestao, /admin e /setup fora do canal Tailscale
        #    e impede superuser de logar pelo canal público
        admin_sec = User.objects.create_superuser('admin_sec', 'a@a.com', 'AdminPass123!')
        with override_settings(ENFORCE_SPLIT_ADMIN=True):
            for path in ('/gestao/', '/admin/', '/setup/'):
                r_pub = self.client.get(path, HTTP_X_ADMIN_CHANNEL='public')
                self.assertEqual(r_pub.status_code, 404)
                r_empty = self.client.get(path)
                self.assertEqual(r_empty.status_code, 404)

            r_ts = self.client.get('/gestao/', HTTP_X_ADMIN_CHANNEL='tailscale')
            self.assertNotEqual(r_ts.status_code, 404)

            r_admin_pub = self.client.post(reverse('core:login'), {
                'username': admin_sec.username,
                'password': 'AdminPass123!',
            }, HTTP_X_ADMIN_CHANNEL='public', REMOTE_ADDR='198.51.100.11')
            self.assertEqual(r_admin_pub.status_code, 200)
            self.assertFalse(r_admin_pub.wsgi_request.user.is_authenticated)

        # 2. Rate-limit de login após 5 falhas -> 6ª retorna HTTP 429
        for _ in range(5):
            r_fail = self.client.post(reverse('core:login'), {
                'username': 'sec_user',
                'password': 'wrong',
            }, REMOTE_ADDR='198.51.100.10')
            self.assertEqual(r_fail.status_code, 200)

        r_locked = self.client.post(reverse('core:login'), {
            'username': 'sec_user',
            'password': 'CorrectPassword123!',
        }, REMOTE_ADDR='198.51.100.10')
        self.assertEqual(r_locked.status_code, 429)

        # 3. Upload de logo falso (MIME image/png mas bytes HTML/JS) é rejeitado
        cache.clear()
        self.client.force_login(u)
        fake_png = SimpleUploadedFile('evil.png', b'<script>alert(1)</script>', content_type='image/png')
        r_logo = self.client.post(reverse('core:minha_empresa'), {
            'nome': 'Empresa Segura',
            'logo': fake_png,
        }, follow=True)
        org.refresh_from_db()
        self.assertEqual(org.logo_data_uri, '')
        self.assertContains(r_logo, 'assinatura binária inválida')

    def test_login_case_insensitive_e_por_email(self):
        org = Organizacao.objects.create(nome='Empresa Exemplo Ltda')
        Licenca.objects.create(organizacao=org, status='ativa')
        u = User.objects.create_user('MariaSilva', email='maria@exemplo.com.br', password='ClientPass123!')
        MembroOrganizacao.objects.create(usuario=u, organizacao=org, papel='admin')

        # 1. Login digitando tudo minúsculo ("mariasilva" != "MariaSilva")
        r_lower = self.client.post(reverse('core:login'), {
            'username': 'mariasilva',
            'password': 'ClientPass123!',
        }, REMOTE_ADDR='198.51.100.55')
        self.assertRedirects(r_lower, reverse('fiscal:configuracao'))

        self.client.logout()

        # 2. Login digitando o e-mail em maiúsculas/minúsculas
        r_email = self.client.post(reverse('core:login'), {
            'username': 'Maria@Exemplo.com.br',
            'password': 'ClientPass123!',
        }, REMOTE_ADDR='198.51.100.56')
        self.assertRedirects(r_email, reverse('fiscal:configuracao'))

    def test_vincular_usuario_multi_empresa_e_desvincular(self):
        admin_user = User.objects.create_superuser('owner_multi', 'owner_m@exemplo.com', 'OwnerPass123!')
        org1 = Organizacao.objects.create(nome='Matriz Alpha Ltda')
        org2 = Organizacao.objects.create(nome='Filial Beta Ltda')
        Licenca.objects.create(organizacao=org1, status='ativa', max_usuarios=5)
        Licenca.objects.create(organizacao=org2, status='ativa', max_usuarios=5)

        u = User.objects.create_user('operador_compartilhado', email='op@exemplo.com.br', password='OpPass123!')
        MembroOrganizacao.objects.create(usuario=u, organizacao=org1, papel='admin')

        self.client.force_login(admin_user)
        # Vincular mesmo usuário na Filial Beta Ltda
        resp_vinc = self.client.post(reverse('core:gestao_cliente_detail', kwargs={'pk': org2.pk}), {
            'acao_form': 'vincular_usuario_existente',
            'usuario_id': u.pk,
            'papel': 'operador',
        })
        self.assertRedirects(resp_vinc, reverse('core:gestao_cliente_detail', kwargs={'pk': org2.pk}))
        self.assertTrue(MembroOrganizacao.objects.filter(usuario=u, organizacao=org2).exists())

        # Usuário troca de contexto entre org1 e org2
        self.client.force_login(u)
        r_troca = self.client.post(reverse('core:selecionar_org', kwargs={'org_id': org2.pk}))
        self.assertRedirects(r_troca, reverse('fiscal:configuracao'))
        self.assertEqual(self.client.session['org_ativa_id'], org2.pk)

        # Desvincular de org2 não apaga usuário nem vínculo com org1
        self.client.force_login(admin_user)
        m2 = MembroOrganizacao.objects.get(usuario=u, organizacao=org2)
        self.client.post(reverse('core:gestao_cliente_detail', kwargs={'pk': org2.pk}), {
            'acao_form': 'desvincular_usuario',
            'membro_id': m2.pk,
        })
        self.assertFalse(MembroOrganizacao.objects.filter(usuario=u, organizacao=org2).exists())
        self.assertTrue(MembroOrganizacao.objects.filter(usuario=u, organizacao=org1).exists())
        self.assertTrue(User.objects.filter(pk=u.pk).exists())

    def test_recuperacao_senha_por_email_e_meu_perfil(self):
        import re
        from django.core import mail
        from django.core.cache import cache

        cache.clear()
        org = Organizacao.objects.create(nome='Empresa Reset Ltda')
        Licenca.objects.create(organizacao=org, status='ativa')
        u = User.objects.create_user('joao.reset', email='joao@exemplo.com.br', password='OldPassword123!')
        MembroOrganizacao.objects.create(usuario=u, organizacao=org, papel='admin')
        sup = User.objects.create_superuser('admin_nao_reseta', 'sup@exemplo.com.br', 'SupPass123!')

        # 1. Superuser não recebe e-mail de reset público (mesma resposta neutra)
        mail.outbox.clear()
        r_sup = self.client.post(reverse('core:esqueci_senha'), {
            'identificador': 'sup@exemplo.com.br',
        }, REMOTE_ADDR='198.51.100.70')
        self.assertRedirects(r_sup, reverse('core:login'))
        self.assertEqual(len(mail.outbox), 0)

        # 2. Cliente comum solicita redefinição -> e-mail gerado em outbox com URL /redefinir-senha/
        r_req = self.client.post(reverse('core:esqueci_senha'), {
            'identificador': 'joao@exemplo.com.br',
        }, REMOTE_ADDR='198.51.100.71')
        self.assertRedirects(r_req, reverse('core:login'))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ['joao@exemplo.com.br'])

        m = re.search(r'(/redefinir-senha/[^\s"<]+)', mail.outbox[0].body)
        self.assertIsNotNone(m)
        reset_path = m.group(1)

        # 3. Acessar link e definir nova senha
        r_get = self.client.get(reset_path)
        self.assertEqual(r_get.status_code, 200)
        r_post = self.client.post(reset_path, {
            'password': 'NewStrongPassword123!',
            'password_confirm': 'NewStrongPassword123!',
        })
        self.assertRedirects(r_post, reverse('core:login'))

        u.refresh_from_db()
        self.assertTrue(u.check_password('NewStrongPassword123!'))

        # 4. Cliente atualiza e-mail pelo Meu Perfil
        self.client.force_login(u)
        r_prof = self.client.post(reverse('core:meu_perfil'), {
            'acao': 'email',
            'email': 'joao.novo@exemplo.com.br',
        })
        self.assertRedirects(r_prof, reverse('core:meu_perfil'))
        u.refresh_from_db()
        self.assertEqual(u.email, 'joao.novo@exemplo.com.br')

