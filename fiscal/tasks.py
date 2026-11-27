"""
Tarefas de monitoramento periódico (Celery + Fallback Assíncrono em Thread).

Respeita isolamento Multi-Tenant, vigência da licença, validade do certificado,
cooldown cStat 656 (exclusivo SEFAZ DF-e) e trava de concorrência por CNPJ.
"""

import logging
import threading
import uuid
from datetime import date

from django.conf import settings
from django.core.cache import cache
from django.db import close_old_connections
from django.utils import timezone

logger = logging.getLogger('fiscal')

try:
    from celery import shared_task
except ImportError:
    def shared_task(*args, **kwargs):
        def decorator(func):
            return func
        return decorator


def _configs_elegiveis(
    config_id=None,
    verificar_agendamento: bool = True,
    respeitar_cooldown_sefaz: bool = True,
):
    from .models import ConfiguracaoFiscal

    qs = ConfiguracaoFiscal.objects.select_related('organizacao', 'organizacao__licenca').filter(
        ativo=True,
        organizacao__ativo=True,
    )
    if config_id is not None:
        qs = qs.filter(pk=config_id)

    elegiveis = []
    agora = timezone.now()
    for cfg in qs:
        licenca = getattr(cfg.organizacao, 'licenca', None)
        if not licenca or not licenca.esta_valida:
            continue
        if verificar_agendamento and not licenca.consulta_automatica_habilitada:
            continue
        if not cfg.tem_certificado or not cfg.senha_certificado or cfg.certificado_vencido:
            continue
        if respeitar_cooldown_sefaz and cfg.bloqueado_ate and cfg.bloqueado_ate > agora:
            continue
        elegiveis.append(cfg)
    return elegiveis


@shared_task(name='fiscal.buscar_documentos_fiscais')
def buscar_documentos_fiscais(config_id=None):
    """Consulta a SEFAZ (DistribuicaoDFe) para todas as configurações elegíveis."""
    from .services import consultar_dfe, processar_retorno_dfe

    corr_id = uuid.uuid4().hex[:12]
    configs = _configs_elegiveis(
        config_id=config_id,
        verificar_agendamento=(config_id is None),
        respeitar_cooldown_sefaz=True,
    )
    if not configs:
        return 'Nenhuma configuração elegível para consulta DF-e.'

    total_geral = 0
    for config in configs:
        lock_key = f'lock_sefaz_dfe_{config.pk}'
        if not cache.add(lock_key, corr_id, timeout=300):
            logger.info(f'[{corr_id}] Consulta DF-e já em andamento para CNPJ {config.cnpj}.')
            continue

        try:
            config.em_consulta = True
            config.save(update_fields=['em_consulta'])

            consultas = 0
            while consultas < 20:
                consultas += 1
                xml_response, sucesso = consultar_dfe(config, correlation_id=corr_id)
                if not sucesso or not xml_response:
                    break

                qtd = processar_retorno_dfe(xml_response, config, correlation_id=corr_id)
                total_geral += qtd
                config.refresh_from_db()

                if config.bloqueado_ate and config.bloqueado_ate > timezone.now():
                    break
                if config.ult_nsu >= config.max_nsu:
                    break
                if qtd == 0:
                    break
        except Exception as exc:
            logger.error(f'[{corr_id}] Falha isolada no CNPJ {config.cnpj}: {exc}', exc_info=True)
        finally:
            config.em_consulta = False
            config.save(update_fields=['em_consulta'])
            cache.delete(lock_key)

    return f'{total_geral} documento(s) DF-e processado(s).'


@shared_task(name='fiscal.manifestar_ciencia_automatica')
def manifestar_ciencia_automatica(config_id=None):
    """Envia Ciência da Operação automática apenas para configurações que habilitaram a opção."""
    from .models import DocumentoFiscalEntrada
    from .services import EVENTO_CIENCIA, enviar_manifestacao

    corr_id = uuid.uuid4().hex[:12]
    configs = [c for c in _configs_elegiveis(config_id=config_id) if c.ciencia_automatica]
    enviadas = 0

    for config in configs:
        licenca = getattr(config.organizacao, 'licenca', None)
        if not licenca or not licenca.manifestacao_habilitada:
            continue

        docs_pendentes = DocumentoFiscalEntrada.objects.filter(
            organizacao=config.organizacao,
            configuracao=config,
            tipo_documento='nfe',
            status_manifestacao='sem_manifestacao',
            situacao='autorizada',
        ).order_by('criado_em')[:10]

        for doc in docs_pendentes:
            sucesso, _msg = enviar_manifestacao(config, doc, EVENTO_CIENCIA, correlation_id=corr_id)
            if sucesso:
                enviadas += 1

    return f'{enviadas} manifestação(ões) de ciência enviada(s).'


@shared_task(name='fiscal.buscar_nfse')
def buscar_nfse(config_id=None, ano: int | None = None):
    """Consulta o portal NFS-e Nacional (e API Sefin) ignorando cooldown SEFAZ DF-e."""
    from .services_nfse import consultar_e_processar_nfse

    corr_id = uuid.uuid4().hex[:12]
    configs = _configs_elegiveis(
        config_id=config_id,
        verificar_agendamento=(config_id is None and ano is None),
        respeitar_cooldown_sefaz=False,
    )
    total = 0

    data_inicio = None
    data_fim = None
    if ano is not None:
        ano_int = int(ano)
        data_inicio = date(ano_int, 1, 1)
        data_fim = min(date(ano_int, 12, 31), date.today())

    for config in configs:
        lock_key = f'lock_nfse_{config.pk}'
        if not cache.add(lock_key, corr_id, timeout=600):
            continue
        try:
            total += consultar_e_processar_nfse(
                config,
                data_inicio=data_inicio,
                data_fim=data_fim,
                correlation_id=corr_id,
            )
        except Exception as exc:
            logger.error(f'[{corr_id}] Erro NFS-e ({config.cnpj}): {exc}', exc_info=True)
        finally:
            cache.delete(lock_key)

    return f'NFS-e: {total} documento(s) processado(s).'


def _rodar_em_thread(config_ids: list[int], apenas_nfse_ano: int | None = None):
    close_old_connections()
    try:
        for cid in config_ids:
            if apenas_nfse_ano is not None:
                buscar_nfse(config_id=cid, ano=apenas_nfse_ano)
            else:
                buscar_documentos_fiscais(config_id=cid)
                buscar_nfse(config_id=cid)
    finally:
        close_old_connections()


def disparar_consulta_background(organizacao, config_id=None) -> str:
    """
    Dispara consulta imediata via Celery (se CELERY_ENABLED=True e broker ativo)
    ou em thread daemon isolada para funcionar sem Redis/Celery.
    """
    from .models import ConfiguracaoFiscal

    qs = ConfiguracaoFiscal.objects.filter(organizacao=organizacao, ativo=True)
    if config_id:
        qs = qs.filter(pk=config_id)
    ids = list(qs.values_list('id', flat=True))
    if not ids:
        return 'sem_config'

    if getattr(settings, 'CELERY_ENABLED', False):
        try:
            for cid in ids:
                buscar_documentos_fiscais.delay(config_id=cid)
                buscar_nfse.delay(config_id=cid)
            return 'celery'
        except Exception as exc:
            logger.warning(f'Celery indisponível ({exc}); executando em thread local.')

    t = threading.Thread(target=_rodar_em_thread, args=(ids,), daemon=True)
    t.start()
    return 'thread'


def disparar_busca_nfse_ano_background(organizacao, ano: int, config_id=None) -> str:
    """Dispara varredura retroativa de NFS-e de todo o ano informado (ex.: 2026 inteiro)."""
    from .models import ConfiguracaoFiscal

    qs = ConfiguracaoFiscal.objects.filter(organizacao=organizacao, ativo=True)
    if config_id:
        qs = qs.filter(pk=config_id)
    ids = list(qs.values_list('id', flat=True))
    if not ids:
        return 'sem_config'

    if getattr(settings, 'CELERY_ENABLED', False):
        try:
            for cid in ids:
                buscar_nfse.delay(config_id=cid, ano=int(ano))
            return 'celery'
        except Exception as exc:
            logger.warning(f'Celery indisponível ({exc}); executando NFS-e anual em thread.')

    t = threading.Thread(target=_rodar_em_thread, args=(ids, int(ano)), daemon=True)
    t.start()
    return 'thread'
