from django.contrib import admin
from .models import Licenca, MembroOrganizacao, Organizacao


@admin.register(Organizacao)
class OrganizacaoAdmin(admin.ModelAdmin):
    list_display = ('nome', 'slug', 'documento', 'ativo', 'criado_em')
    search_fields = ('nome', 'slug', 'documento')
    list_filter = ('ativo',)


@admin.register(Licenca)
class LicencaAdmin(admin.ModelAdmin):
    list_display = ('organizacao', 'chave', 'plano', 'status', 'max_cnpjs', 'data_expiracao')
    search_fields = ('organizacao__nome', 'chave')
    list_filter = ('plano', 'status')


@admin.register(MembroOrganizacao)
class MembroOrganizacaoAdmin(admin.ModelAdmin):
    list_display = ('usuario', 'organizacao', 'papel', 'ativo', 'criado_em')
    list_filter = ('papel', 'ativo')
    search_fields = ('usuario__username', 'organizacao__nome')
