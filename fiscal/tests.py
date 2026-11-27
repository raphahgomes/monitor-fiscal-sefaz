import base64
import gzip
import io
import zipfile
from decimal import Decimal

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from core.models import Licenca, MembroOrganizacao, Organizacao
from core.tests import gerar_pfx_teste
from fiscal.models import ConfiguracaoFiscal, DocumentoFiscalEntrada, LogConsultaSefaz
from fiscal.parsers import parse_xml_documento
from fiscal.services import processar_retorno_dfe

User = get_user_model()


class FiscalSchemasUploadAndExportTests(TestCase):
    def setUp(self):
        self.org = Organizacao.objects.create(
            nome='Empresa Comercial Teste',
            documento='12345678000199',
            auto_exportar_xml=True,
        )
        self.licenca = Licenca.objects.create(
            organizacao=self.org,
            status='ativa',
            max_cnpjs=1,
            max_usuarios=5,
        )
        self.user = User.objects.create_user('fiscal_user', password='FiscalPass123!')
        MembroOrganizacao.objects.create(usuario=self.user, organizacao=self.org, papel='admin')
        self.client.force_login(self.user)

    def test_upload_pfx_autopreenche_cnpj_e_respeita_cota(self):
        pfx_bytes = gerar_pfx_teste('COMERCIAL TESTE SA:12345678000199', senha='abc123')
        pfx_file = SimpleUploadedFile('certificado.pfx', pfx_bytes, content_type='application/x-pkcs12')

        resp = self.client.post(reverse('fiscal:configuracao'), {
            'acao': 'salvar',
            'arquivo_pfx': pfx_file,
            'senha_certificado': 'abc123',
            'uf_codigo': '35',
            'ambiente': '1',
            'ativo': 'on',
        })
        self.assertRedirects(resp, reverse('fiscal:configuracao'))

        cfg = ConfiguracaoFiscal.objects.get(organizacao=self.org, cnpj='12345678000199')
        self.assertEqual(cfg.razao_social, 'COMERCIAL TESTE SA')
        self.assertTrue(cfg.tem_certificado)
        self.assertEqual(cfg.senha_certificado, 'abc123')

        # Tentar cadastrar segundo CNPJ com max_cnpjs=1 deve ser bloqueado
        pfx2 = gerar_pfx_teste('FILIAL TESTE SA:99887766000155', senha='abc123')
        resp2 = self.client.post(reverse('fiscal:configuracao'), {
            'acao': 'salvar',
            'arquivo_pfx': SimpleUploadedFile('filial.pfx', pfx2, content_type='application/x-pkcs12'),
            'senha_certificado': 'abc123',
            'uf_codigo': '35',
            'ambiente': '1',
            'ativo': 'on',
        })
        self.assertEqual(resp2.status_code, 200)
        self.assertEqual(ConfiguracaoFiscal.objects.filter(organizacao=self.org).count(), 1)

    def test_parsers_todos_schemas_e_xml_corrompido(self):
        # 1. NF-e com & não escapado e caractere de controle \x07 + itens
        nfe_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">'
            b'<NFe><infNFe Id="NFe35261111111111000111550010000003211000003210">'
            b'<ide><nNF>321</nNF><serie>1</serie><natOp>VENDA A & B\x07</natOp><dhEmi>2026-11-10T10:00:00-03:00</dhEmi></ide>'
            b'<emit><CNPJ>11111111000111</CNPJ><xNome>FORNECEDOR A & B LTDA</xNome></emit>'
            b'<dest><CNPJ>12345678000199</CNPJ><xNome>EMPRESA COMERCIAL</xNome></dest>'
            b'<det nItem="1"><prod><cProd>SKU01</cProd><xProd>Teclado Mecanico</xProd><NCM>84716052</NCM><qCom>2.00</qCom><vUnCom>150.00</vUnCom><vProd>300.00</vProd></prod></det>'
            b'<total><ICMSTot><vNF>300.00</vNF></ICMSTot></total>'
            b'</infNFe></NFe></nfeProc>'
        )
        dados, err = parse_xml_documento(nfe_xml, '12345678000199')
        self.assertIsNone(err)
        self.assertEqual(dados['tipo_documento'], 'nfe')
        self.assertEqual(dados['papel_empresa'], 'destinatario')
        self.assertEqual(dados['valor_total'], Decimal('300.00'))
        self.assertEqual(dados['emitente_nome'], 'FORNECEDOR A & B LTDA')

        doc = DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            chave_acesso=dados['chave_acesso'],
            tipo_documento='nfe',
            emitente_cnpj=dados['emitente_cnpj'],
            emitente_nome=dados['emitente_nome'],
            numero_nf='321',
            valor_total=dados['valor_total'],
            xml_completo=dados['xml_completo'],
        )
        itens = doc.extrair_itens_detalhados()
        self.assertEqual(len(itens), 1)
        self.assertEqual(itens[0]['nome'], 'Teclado Mecanico')
        self.assertEqual(itens[0]['ncm'], '84716052')

        # 2. NFC-e (modelo 65 na chave)
        nfce_xml = nfe_xml.replace(
            b'35261111111111000111550010000003211000003210',
            b'35261111111111000111650010000003221000003220',
        )
        dados_nfce, err = parse_xml_documento(nfce_xml, '12345678000199')
        self.assertIsNone(err)
        self.assertEqual(dados_nfce['tipo_documento'], 'nfce')

        # 3. CT-e Complementar (tpCTe=1) deve priorizar protCTe/infProt/chCTe
        cte_comp_xml = '''<?xml version="1.0" encoding="utf-8"?>
        <cteProc xmlns="http://www.portalfiscal.inf.br/cte">
          <CTe><infCte Id="CTe35261122222222000122570010000009991000009990">
            <ide><nCT>999</nCT><serie>1</serie><tpCTe>1</tpCTe><modal>01</modal><UFIni>SP</UFIni><xMunIni>Santos</xMunIni><UFFim>MG</UFFim><xMunFim>Extrema</xMunFim><dhEmi>2026-11-12T09:00:00-03:00</dhEmi></ide>
            <emit><CNPJ>22222222000122</CNPJ><xNome>TRANS LOG</xNome></emit>
            <toma3><CNPJ>12345678000199</CNPJ></toma3>
            <vPrest><vTPrest>1250.50</vTPrest></vPrest>
            <infCteComp><chCTe>35261122222222000122570010000001111000001110</chCTe></infCteComp>
          </infCte></CTe>
          <protCTe><infProt><chCTe>35261122222222000122570010000009991000009990</chCTe><nProt>135260001234567</nProt></infProt></protCTe>
        </cteProc>'''
        dados_cte, err = parse_xml_documento(cte_comp_xml, '12345678000199')
        self.assertIsNone(err)
        self.assertEqual(dados_cte['tipo_documento'], 'cte')
        self.assertEqual(dados_cte['chave_acesso'], '35261122222222000122570010000009991000009990')
        self.assertEqual(dados_cte['uf_origem'], 'SP')
        self.assertEqual(dados_cte['uf_destino'], 'MG')

        # 4. MDF-e
        mdfe_xml = '''<mdfeProc><MDFe><infMDFe Id="MDFe35261122222222000122580010000000501000000500">
            <ide><nMDF>50</nMDF><serie>1</serie><UFIni>SP</UFIni><UFFim>PR</UFFim></ide>
            <emit><CNPJ>22222222000122</CNPJ><xNome>TRANS LOG</xNome></emit>
            <tot><vCarga>50000.00</vCarga></tot>
        </infMDFe></MDFe></mdfeProc>'''
        dados_mdfe, err = parse_xml_documento(mdfe_xml, '12345678000199')
        self.assertIsNone(err)
        self.assertEqual(dados_mdfe['tipo_documento'], 'mdfe')
        self.assertEqual(dados_mdfe['valor_total'], Decimal('50000.00'))

        # 5. CC-e de CT-e (<infCorrecao>)
        cce_cte_xml = '''<procEventoCTe><eventoCTe><infEvento>
            <CNPJ>22222222000122</CNPJ>
            <chCTe>35261122222222000122570010000009991000009990</chCTe>
            <tpEvento>110110</tpEvento><nSeqEvento>1</nSeqEvento>
            <detEvento><infCorrecao><grupoAlterado>rodo</grupoAlterado><campoAlterado>placa</campoAlterado><valorAlterado>ABC1D23</valorAlterado></infCorrecao></detEvento>
        </infEvento></eventoCTe></procEventoCTe>'''
        dados_cce, err = parse_xml_documento(cce_cte_xml, '12345678000199')
        self.assertIsNone(err)
        self.assertEqual(dados_cce['tipo_documento'], 'cce')
        self.assertIn('ABC1D23', dados_cce['texto_correcao'])

        # 6. NFS-e Nacional SPED, ABRASF e Municipal
        nfse_sped = '''<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse"><infNFSe Id="NFS355030822111111110001110000000000012611">
            <nNFSe>45</nNFSe><emit><CNPJ>33333333000133</CNPJ><xNome>CONSULTORIA SPED</xNome></emit>
            <valores><vLiq>2500.00</vLiq></valores>
            <DPS><infDPS><dhEmi>2026-11-15T14:00:00-03:00</dhEmi><toma><CNPJ>12345678000199</CNPJ><xNome>TOMADOR</xNome></toma></infDPS></DPS>
        </infNFSe></NFSe>'''
        d_sped, _ = parse_xml_documento(nfse_sped, '12345678000199')
        self.assertEqual(d_sped['tipo_documento'], 'nfse')
        self.assertEqual(d_sped['valor_total'], Decimal('2500.00'))

        nfse_abrasf = '''<CompNfse><Nfse><InfNfse><Numero>88</Numero><CodigoVerificacao>ABCD1234</CodigoVerificacao>
            <PrestadorServico><IdentificacaoPrestador><Cnpj>44444444000144</Cnpj></IdentificacaoPrestador><RazaoSocial>SERVICOS ABRASF</RazaoSocial></PrestadorServico>
            <Servico><Valores><ValorServicos>900.00</ValorServicos></Valores><Discriminacao>Assessoria mensal</Discriminacao></Servico>
        </InfNfse></Nfse></CompNfse>'''
        d_ab, _ = parse_xml_documento(nfse_abrasf, '12345678000199')
        self.assertEqual(d_ab['tipo_documento'], 'nfse')
        self.assertEqual(d_ab['numero_nf'], '88')

        nfse_mun = '''<tbnfd><NOTA_FISCAL>
            <ChaveValidacao>CHAVE-MUN-999</ChaveValidacao><NumeroNota>999</NumeroNota>
            <TimbreContribuinteLinha1>PRESTADOR MUNICIPAL</TimbreContribuinteLinha1>
            <TimbreContribuinteLinha4>CNPJ: 55.555.555/0001-55</TimbreContribuinteLinha4>
            <ClienteCNPJCPF>12.345.678/0001-99</ClienteCNPJCPF>
            <ValorTotalNota>450.00</ValorTotalNota>
        </NOTA_FISCAL></tbnfd>'''
        d_mun, _ = parse_xml_documento(nfse_mun, '12345678000199')
        self.assertEqual(d_mun['tipo_documento'], 'nfse')
        self.assertEqual(d_mun['emitente_cnpj'], '55555555000155')

    def test_processar_retorno_dfe_cstat_656_e_cancelamento_por_tenant(self):
        cfg = ConfiguracaoFiscal.objects.create(organizacao=self.org, cnpj='12345678000199')
        outra_org = Organizacao.objects.create(nome='Outra Org', documento='88888888000188')
        chave_alvo = '35261111111111000111550010000007771000007770'
        doc_meu = DocumentoFiscalEntrada.objects.create(organizacao=self.org, chave_acesso=chave_alvo)
        doc_outro = DocumentoFiscalEntrada.objects.create(organizacao=outra_org, chave_acesso=chave_alvo)

        # Evento de cancelamento em lote DistribuicaoDFe
        evt_xml = f'''<procEventoNFe><evento><infEvento>
            <chNFe>{chave_alvo}</chNFe><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento>
        </infEvento></evento></procEventoNFe>'''.encode('utf-8')
        doc_zip_b64 = base64.b64encode(gzip.compress(evt_xml)).decode('ascii')
        ret_138 = f'''<retDistDFeInt xmlns="http://www.portalfiscal.inf.br/nfe">
            <cStat>138</cStat><xMotivo>Documento localizado</xMotivo>
            <ultNSU>000000000000010</ultNSU><maxNSU>000000000000010</maxNSU>
            <loteDistDFeInt><docZip NSU="000000000000010" schema="procEventoNFe_v1.00.xsd">{doc_zip_b64}</docZip></loteDistDFeInt>
        </retDistDFeInt>'''.encode('utf-8')

        processar_retorno_dfe(ret_138, cfg)
        doc_meu.refresh_from_db()
        doc_outro.refresh_from_db()
        self.assertEqual(doc_meu.situacao, 'cancelada')
        self.assertEqual(doc_outro.situacao, 'autorizada')

        # Retorno 656 aplica cooldown bloqueado_ate
        ret_656 = b'<retDistDFeInt><cStat>656</cStat><xMotivo>Consumo Indevido</xMotivo><ultNSU>000000000000010</ultNSU></retDistDFeInt>'
        processar_retorno_dfe(ret_656, cfg)
        cfg.refresh_from_db()
        self.assertIsNotNone(cfg.bloqueado_ate)
        self.assertGreater(cfg.bloqueado_ate, timezone.now())

    def test_ssrf_bloqueado_e_exportacoes_completas(self):
        # Anti-SSRF
        for url_privada in ('http://127.0.0.1:8000/secret.xml', 'http://192.168.1.1/admin.xml'):
            resp = self.client.post(reverse('fiscal:importar_xml_url'), {'url_xml': url_privada}, follow=True)
            self.assertContains(resp, 'bloqueado')

        # Criar documento com XML completo e testar exportações
        cfg = ConfiguracaoFiscal.objects.create(organizacao=self.org, cnpj='12345678000199')
        DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            chave_acesso='35261111111111000111550010000008881000008880',
            tipo_documento='nfe',
            emitente_cnpj='11111111000111',
            emitente_nome='FORNECEDOR EXPORT',
            numero_nf='888',
            data_emissao=timezone.now(),
            valor_total=Decimal('1500.00'),
            xml_completo='<nfeProc><NFe><infNFe><ide><nNF>888</nNF></ide></infNFe></NFe></nfeProc>',
        )
        mes = timezone.now().month
        ano = timezone.now().year

        r_xlsx = self.client.get(reverse('fiscal:exportar_excel'), {'mes': mes, 'ano': ano})
        self.assertEqual(r_xlsx.status_code, 200)
        self.assertIn('spreadsheetml', r_xlsx['Content-Type'])

        r_csv = self.client.get(reverse('fiscal:exportar_csv'), {'mes': mes, 'ano': ano})
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn('FORNECEDOR EXPORT', r_csv.content.decode('utf-8'))

        r_pdf = self.client.get(reverse('fiscal:exportar_pdf'), {'mes': mes, 'ano': ano})
        self.assertEqual(r_pdf.status_code, 200)

        r_zip = self.client.get(reverse('fiscal:exportar_pacote_contabil'), {'mes': mes, 'ano': ano})
        self.assertEqual(r_zip.status_code, 200)
        self.assertEqual(r_zip['Content-Type'], 'application/zip')
        with zipfile.ZipFile(io.BytesIO(r_zip.content), 'r') as zf:
            nomes = zf.namelist()
            self.assertIn(f'Resumo_Fiscal_{mes:02d}_{ano}.xlsx', nomes)
            self.assertTrue(any(n.startswith(f'12345678000199/{ano}-{mes:02d}/NFe/') and n.endswith('.xml') for n in nomes))

    def test_importar_xml_e_pacote_zip(self):
        ConfiguracaoFiscal.objects.create(organizacao=self.org, cnpj='12345678000199')
        nfe_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe"><NFe>'
            b'<infNFe Id="NFe35261199999999000199550010000001231000001234">'
            b'<ide><nNF>123</nNF><serie>1</serie><dhEmi>2026-11-20T12:00:00-03:00</dhEmi></ide>'
            b'<emit><CNPJ>99999999000199</CNPJ><xNome>IMPORT ZIP LTDA</xNome></emit>'
            b'<dest><CNPJ>12345678000199</CNPJ><xNome>EMPRESA COMERCIAL</xNome></dest>'
            b'<total><ICMSTot><vNF>250.00</vNF></ICMSTot></total>'
            b'</infNFe></NFe></nfeProc>'
        )
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, 'w') as zf:
            zf.writestr('notas/nota123.xml', nfe_xml)
        zip_buf.seek(0)

        resp = self.client.post(reverse('fiscal:importar_xml'), {
            'arquivos_xml': SimpleUploadedFile('lote.zip', zip_buf.getvalue(), content_type='application/zip'),
        })
        self.assertRedirects(resp, reverse('fiscal:documento_list'))
        doc = DocumentoFiscalEntrada.objects.get(
            organizacao=self.org,
            chave_acesso='35261199999999000199550010000001231000001234',
        )
        self.assertEqual(doc.emitente_nome, 'IMPORT ZIP LTDA')
        self.assertEqual(doc.valor_total, Decimal('250.00'))

    def test_excluir_certificado_remove_documentos_e_logs_vinculados(self):
        cfg = ConfiguracaoFiscal.objects.create(organizacao=self.org, cnpj='12345678000199', razao_social='Empresa A')
        DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            chave_acesso='35261199999999000199550010000005551000005550',
            emitente_cnpj='99999999000199',
            destinatario_cnpj='12345678000199',
            numero_nf='555',
        )
        LogConsultaSefaz.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            tipo_consulta='dfe',
            codigo_retorno='138',
            sucesso=True,
        )

        resp = self.client.post(reverse('fiscal:configuracao'), {
            'acao': 'excluir',
            'config_id': cfg.pk,
        })
        self.assertRedirects(resp, reverse('fiscal:configuracao'))
        self.assertEqual(ConfiguracaoFiscal.objects.filter(organizacao=self.org).count(), 0)
        self.assertEqual(DocumentoFiscalEntrada.objects.filter(organizacao=self.org).count(), 0)
        self.assertEqual(LogConsultaSefaz.objects.filter(organizacao=self.org).count(), 0)

    def test_download_pdf_nfse_oficial_e_aviso_sefaz_nfe(self):
        from unittest.mock import patch

        cfg = ConfiguracaoFiscal.objects.create(organizacao=self.org, cnpj='12345678000199', razao_social='Empresa PDF')
        nfse = DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            chave_acesso='NFS3550308221111111100011100000000000999',
            tipo_documento='nfse',
            numero_nf='999',
            data_emissao=timezone.now(),
        )
        nfe = DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            chave_acesso='35261111111111000111550010000009981000009980',
            tipo_documento='nfe',
            papel_empresa='destinatario',
            numero_nf='998',
            data_emissao=timezone.now(),
        )

        # 1. NFS-e com PDF oficial retornado do Portal Nacional -> HTTP 200 application/pdf
        with patch('fiscal.views.baixar_danfse_pdf_nfse', return_value=(b'%PDF-1.4\n%EOF', '')):
            r_pdf = self.client.get(reverse('fiscal:download_pdf', kwargs={'pk': nfse.pk}))
        self.assertEqual(r_pdf.status_code, 200)
        self.assertEqual(r_pdf['Content-Type'], 'application/pdf')
        self.assertTrue(r_pdf.content.startswith(b'%PDF'))

        # 2. NF-e redireciona de volta para a origem com aviso claro (SEFAZ não fornece PDF)
        r_nfe = self.client.get(
            reverse('fiscal:download_pdf', kwargs={'pk': nfe.pk}) + '?next=/fiscal/documentos/',
            follow=True,
        )
        self.assertEqual(r_nfe.status_code, 200)
        self.assertContains(r_nfe, 'SEFAZ não disponibiliza PDF oficial')

    def test_dashboard_e_lista_exibem_icones_manifestacao_e_pdf(self):
        DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            chave_acesso='35261111111111000111550010000004441000004440',
            tipo_documento='nfe',
            papel_empresa='destinatario',
            status_manifestacao='sem_manifestacao',
            situacao='autorizada',
            numero_nf='444',
            emitente_nome='FORNECEDOR BOTOES LTDA',
            data_emissao=timezone.now(),
        )
        r_dash = self.client.get(reverse('fiscal:dashboard'))
        self.assertEqual(r_dash.status_code, 200)
        self.assertContains(r_dash, 'download-pdf/')
        self.assertContains(r_dash, 'manifestacao/')

        r_list = self.client.get(reverse('fiscal:documento_list'))
        self.assertEqual(r_list.status_code, 200)
        self.assertContains(r_list, 'download-pdf/')
        self.assertContains(r_list, 'manifestacao/')

    def test_manifestacao_soap_xjust_regras_sefaz(self):
        from fiscal.services import (
            EVENTO_DESCONHECIMENTO,
            EVENTO_NAO_REALIZADA,
            montar_soap_evento_manifestacao,
        )

        # 1. Desconhecimento (210220) sem justificativa nao inclui <xJust>
        xml_desc = montar_soap_evento_manifestacao(
            cnpj='12345678000199',
            chave_acesso='35261111111111000111550010000004441000004440',
            tipo_evento=EVENTO_DESCONHECIMENTO,
            justificativa='',
        )
        self.assertIn('<tpEvento>210220</tpEvento>', xml_desc)
        self.assertNotIn('<xJust>', xml_desc)

        # 2. Operacao nao Realizada (210240) inclui <xJust> devidamente escapado para XML
        xml_nao = montar_soap_evento_manifestacao(
            cnpj='12345678000199',
            chave_acesso='35261111111111000111550010000004441000004440',
            tipo_evento=EVENTO_NAO_REALIZADA,
            justificativa='Mercadoria avariada & recusada no ato da entrega',
        )
        self.assertIn('<tpEvento>210240</tpEvento>', xml_nao)
        self.assertIn('<xJust>Mercadoria avariada &amp; recusada no ato da entrega</xJust>', xml_nao)

    def test_resumo_modal_separado_por_tipo_nfe_nfse_cte(self):
        nfe = DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            chave_acesso='35261111111111000111550010000001111000001110',
            tipo_documento='nfe',
            numero_nf='111',
            emitente_nome='FORNECEDOR PRODUTOS SA',
            valor_total=Decimal('500.00'),
            xml_completo=(
                '<nfeProc><NFe><infNFe>'
                '<det nItem="1"><prod><xProd>Monitor LED 24</xProd><NCM>85285220</NCM><qCom>1</qCom><vProd>500.00</vProd></prod></det>'
                '<total><ICMSTot><vProd>500.00</vProd><vNF>500.00</vNF></ICMSTot></total>'
                '</infNFe></NFe></nfeProc>'
            ),
        )
        nfse = DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            chave_acesso='NFS3550308221111111100011100000000000222',
            tipo_documento='nfse',
            numero_nf='222',
            emitente_nome='CONSULTORIA TECH LTDA',
            valor_total=Decimal('1200.00'),
            xml_completo='<Nfse><InfNfse><Servico><Discriminacao>Consultoria em TI mensal</Discriminacao><Valores><ValorServicos>1200.00</ValorServicos></Valores></Servico></InfNfse></Nfse>',
        )
        cte = DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            chave_acesso='35261122222222000122570010000003331000003330',
            tipo_documento='cte',
            numero_nf='333',
            emitente_nome='TRANSPORTADORA RAPIDA',
            uf_origem='SP',
            municipio_origem='Sao Paulo',
            uf_destino='RJ',
            municipio_destino='Resende',
            valor_total=Decimal('350.00'),
        )

        r_nfe = self.client.get(reverse('fiscal:documento_detail', kwargs={'pk': nfe.pk}) + '?modal=1')
        self.assertEqual(r_nfe.status_code, 200)
        self.assertContains(r_nfe, 'Resumo da Nota Fiscal de Produtos')
        self.assertContains(r_nfe, 'Monitor LED 24')

        r_nfse = self.client.get(reverse('fiscal:documento_detail', kwargs={'pk': nfse.pk}) + '?modal=1')
        self.assertEqual(r_nfse.status_code, 200)
        self.assertContains(r_nfse, 'Prestador do Serviço')
        self.assertContains(r_nfse, 'Discriminação do Serviço')
        self.assertContains(r_nfse, 'Consultoria em TI mensal')

        r_cte = self.client.get(reverse('fiscal:documento_detail', kwargs={'pk': cte.pk}) + '?modal=1')
        self.assertEqual(r_cte.status_code, 200)
        self.assertContains(r_cte, 'Conhecimento de Transporte Eletrônico')
        self.assertContains(r_cte, 'Resumo de Transporte / Frete')

    def test_cstat_656_nao_avanca_nsu_quando_zero_dfe_e_filtro_ano_inteiro(self):
        from datetime import datetime, timezone as dt_timezone

        cfg = ConfiguracaoFiscal.objects.create(organizacao=self.org, cnpj='12345678000199')
        ret_656 = b'<retDistDFeInt><cStat>656</cStat><xMotivo>Consumo Indevido</xMotivo><ultNSU>000000000000069</ultNSU></retDistDFeInt>'
        processar_retorno_dfe(ret_656, cfg)
        cfg.refresh_from_db()
        # Com 0 DF-es no banco e ult_nsu inicial 0, nao pode pular para NSU 69
        self.assertEqual(cfg.ult_nsu, '000000000000000')
        self.assertIsNotNone(cfg.bloqueado_ate)

        # Documentos de Janeiro e Novembro/2026 juntos quando mes=0
        DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            chave_acesso='35260111111111000111550010000000101000000100',
            tipo_documento='nfe',
            numero_nf='10',
            emitente_nome='FORNECEDOR JANEIRO',
            data_emissao=datetime(2026, 1, 15, 10, 0, tzinfo=dt_timezone.utc),
            xml_completo='<nfeProc><NFe><infNFe><ide><nNF>10</nNF></ide></infNFe></NFe></nfeProc>',
        )
        DocumentoFiscalEntrada.objects.create(
            organizacao=self.org,
            configuracao=cfg,
            chave_acesso='35261111111111000111550010000000201000000200',
            tipo_documento='nfe',
            numero_nf='20',
            emitente_nome='FORNECEDOR NOVEMBRO',
            data_emissao=datetime(2026, 11, 15, 10, 0, tzinfo=dt_timezone.utc),
            xml_completo='<nfeProc><NFe><infNFe><ide><nNF>20</nNF></ide></infNFe></NFe></nfeProc>',
        )

        r_ano = self.client.get(reverse('fiscal:documento_list'), {'mes': '0', 'ano': '2026'})
        self.assertEqual(r_ano.status_code, 200)
        self.assertContains(r_ano, 'FORNECEDOR JANEIRO')
        self.assertContains(r_ano, 'FORNECEDOR NOVEMBRO')

        r_zip = self.client.get(reverse('fiscal:exportar_pacote_contabil'), {'mes': '0', 'ano': '2026'})
        self.assertEqual(r_zip.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(r_zip.content), 'r') as zf:
            nomes = zf.namelist()
            self.assertIn('Resumo_Fiscal_2026_Completo.xlsx', nomes)
            self.assertTrue(any('2026-01/NFe/' in n for n in nomes))
            self.assertTrue(any('2026-11/NFe/' in n for n in nomes))

    def test_baixar_xml_nfse_sefin_decodifica_gzip_b64(self):
        from unittest.mock import MagicMock, patch
        from fiscal.services_nfse import baixar_xml_nfse_sefin

        xml_orig = b'<?xml version="1.0" encoding="utf-8"?><NFSe><infNFSe Id="NFS123"><nNFSe>77</nNFSe></infNFSe></NFSe>'
        b64_gz = base64.b64encode(gzip.compress(xml_orig)).decode('ascii')

        mock_resp = MagicMock()
        mock_resp.ok = True
        mock_resp.json.return_value = {'nfseXmlGZipB64': b64_gz}

        with patch('fiscal.services_nfse.requests.get', return_value=mock_resp):
            out = baixar_xml_nfse_sefin('/tmp/fake.pem', 'NFS123')
        self.assertIsNotNone(out)
        self.assertIn('<nNFSe>77</nNFSe>', out)

