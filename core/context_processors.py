"""
Context processors globais para White-Label, Licença e Multi-CNPJ.
"""

from core.models import MembroOrganizacao


def core_context(request):
    user = getattr(request, 'user', None)

    if user and user.is_authenticated and user.is_superuser:
        return {
            'org_atual': None,
            'licenca_atual': None,
            'white_label': {
                'nome': 'Painel de Licenças',
                'subtitulo': 'Administração Comercial SaaS',
                'cor_primaria': '#1d4ed8',
                'logo_data_uri': '',
            },
            'orgs_usuario': [],
            'cnpjs_disponiveis': [],
            'cnpj_filtro_global': 'todos',
            'app_version': '2.0.0',
        }

    org = getattr(request, 'organizacao', None)
    licenca = getattr(request, 'licenca', None) or (getattr(org, 'licenca', None) if org else None)

    white_label = {
        'nome': (org.nome_exibicao.strip() if org and org.nome_exibicao else '') or 'Monitor Fiscal',
        'subtitulo': (org.subtitulo_exibicao.strip() if org and org.subtitulo_exibicao else '') or 'Gestão de DF-e · NFS-e · SEFAZ',
        'cor_primaria': (org.cor_primaria if org and org.cor_primaria else '#1d4ed8'),
        'logo_data_uri': (org.logo_data_uri if org else ''),
    }

    orgs_usuario = []
    cnpjs_disponiveis = []
    if user and user.is_authenticated:
        orgs_usuario = [
            m.organizacao
            for m in MembroOrganizacao.objects.select_related('organizacao')
            .filter(usuario=user, ativo=True, organizacao__ativo=True)
            .order_by('organizacao__nome')
        ]

        if org:
            from fiscal.models import ConfiguracaoFiscal
            cnpjs_disponiveis = list(
                ConfiguracaoFiscal.objects.filter(organizacao=org)
                .order_by('cnpj')
                .values('id', 'cnpj', 'razao_social', 'ativo')
            )

    return {
        'org_atual': org,
        'licenca_atual': licenca,
        'white_label': white_label,
        'orgs_usuario': orgs_usuario,
        'cnpjs_disponiveis': cnpjs_disponiveis,
        'cnpj_filtro_global': request.GET.get('cnpj', 'todos') if hasattr(request, 'GET') else 'todos',
        'app_version': '2.0.0',
    }
