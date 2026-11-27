import time

from django.core.management.base import BaseCommand

from fiscal.tasks import (
    buscar_documentos_fiscais,
    buscar_nfse,
    manifestar_ciencia_automatica,
)


class Command(BaseCommand):
    help = 'Executa o monitoramento fiscal (DF-e, NFS-e e Ciência Automática) para todas as empresas ativas.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--loop',
            action='store_true',
            help='Mantém o comando rodando em loop contínuo.',
        )
        parser.add_argument(
            '--intervalo',
            type=int,
            default=1800,
            help='Intervalo em segundos entre execuções no modo --loop (padrão: 1800s).',
        )

    def handle(self, *args, **options):
        rodar_loop = options['loop']
        intervalo = max(60, options['intervalo'])

        while True:
            self.stdout.write(self.style.NOTICE('Iniciando ciclo de monitoramento fiscal...'))
            res_dfe = buscar_documentos_fiscais()
            res_nfse = buscar_nfse()
            res_ciencia = manifestar_ciencia_automatica()
            self.stdout.write(self.style.SUCCESS(f'DF-e: {res_dfe} | {res_nfse} | {res_ciencia}'))

            if not rodar_loop:
                break
            time.sleep(intervalo)
