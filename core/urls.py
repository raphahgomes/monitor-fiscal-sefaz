from django.urls import path
from . import views

app_name = 'core'

urlpatterns = [
    path('', views.HomeRedirectView.as_view(), name='home'),
    path('setup/', views.SetupInicialView.as_view(), name='setup_inicial'),
    path('login/', views.LoginView.as_view(), name='login'),
    path('ativar-licenca/', views.AtivarLicencaView.as_view(), name='ativar_licenca'),
    path('esqueci-senha/', views.EsqueciSenhaView.as_view(), name='esqueci_senha'),
    path('redefinir-senha/<uidb64>/<token>/', views.RedefinirSenhaConfirmView.as_view(), name='redefinir_senha_confirm'),
    path('logout/', views.LogoutView.as_view(), name='logout'),
    path('licenca-bloqueada/', views.LicencaBloqueadaView.as_view(), name='licenca_bloqueada'),
    path('minha-empresa/', views.MinhaEmpresaWhiteLabelView.as_view(), name='minha_empresa'),
    path('meu-perfil/', views.MeuPerfilView.as_view(), name='meu_perfil'),
    path('selecionar-organizacao/<int:org_id>/', views.SelecionarOrganizacaoView.as_view(), name='selecionar_org'),

    # PWA & Saúde
    path('manifest.json', views.PWAManifestView.as_view(), name='pwa_manifest'),
    path('sw.js', views.PWAServiceWorkerView.as_view(), name='pwa_sw'),
    path('healthz/', views.HealthcheckView.as_view(), name='healthz'),

    # Painel Comercial de Licenças (Superusuário)
    path('gestao/', views.GestaoDashboardView.as_view(), name='gestao_dashboard'),
    path('gestao/clientes/novo/', views.GestaoClienteCreateView.as_view(), name='gestao_cliente_create'),
    path('gestao/clientes/<int:pk>/', views.GestaoClienteDetailView.as_view(), name='gestao_cliente_detail'),
    path('gestao/clientes/<int:pk>/acao-licenca/', views.GestaoLicencaActionView.as_view(), name='gestao_licenca_action'),
]
