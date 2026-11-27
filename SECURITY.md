# Política de Segurança, Compliance (ISO/IEC 27001 · OEA · LGPD) e Proteção de Repositório

Este documento descreve os controles técnicos implementados no **Monitor Fiscal SaaS** para proteção contra vazamento de informações sigilosas, isolamento entre empresas clientes (Multi-Tenant) e segurança da infraestrutura em produção.

---

## 1. Blindagem Contra Vazamento de Dados no Repositório

Nenhum segredo, certificado, credencial SMTP, backup de banco ou endereço privado de infraestrutura deve ser versionado no Git:

- **`.gitignore` restritivo**: bloqueia `.env`, `.env.*` (exceto `.env.example`), certificados (`.pfx`, `.p12`, `.pem`, `.key`, `.crt`, `.cer`, `.der`, `.jks`), bancos SQLite/dumps (`.sqlite3`, `.sql`, `.dump`, `.bak`), pastas `media/`, `logs/`, `backups/`, `ts-state/` e exports (`.zip`, `.xlsx`, `.xml`).
- **Auditoria automatizada ([scripts/verificar_seguranca_repo.py](scripts/verificar_seguranca_repo.py))**:
  - Executável manualmente (`python scripts/verificar_seguranca_repo.py`) e acoplada ao hook **`.git/hooks/pre-commit`**.
  - Bloqueia o commit caso detecte chaves privadas (`BEGIN ... PRIVATE KEY`), tokens (`ghp_`, `AKIA`, `tskey-`), senhas/chaves preenchidas em arquivos rastreados, IPs privados de VPN, domínios privados reais ou e-mails operacionais reais fora do `.env`.
- **`.env.example` limpo**: contém apenas placeholders e orientações de geração de chaves.

---

## 2. Controles Alinhados à ISO/IEC 27001 e Critérios OEA (Segurança da Informação & Cadeia Logística)

| Domínio | Controle Implementado no Sistema |
|---|---|
| **Segregação de Funções & Ambientes (Split-Horizon)** | O Nginx ([deploy/nginx/gateway.conf](deploy/nginx/gateway.conf)) e `TenantAndLicenseMiddleware` separam o canal público dos clientes (`:8080`, onde `/gestao/`, `/admin/` e `/setup/` retornam `404` e login de `superuser` é bloqueado) do canal privado VPN (`:8081`). O administrador de licenças não acessa documentos fiscais privados das organizações clientes. |
| **Controle de Acesso Lógico & Menor Privilégio** | Isolamento estrito por `Organizacao` em todas as queries (`TenantFiscalMixin`). Contas clientes suportam vínculo controlado por organização (`MembroOrganizacao` com papéis `admin`, `operador`, `leitura`) e autenticação protegida contra força bruta (`HTTP 429` após 5 falhas por IP/usuário em `/login/`, `/ativar-licenca/` e `/esqueci-senha/`). |
| **Criptografia de Credenciais & Certificados A1** | Arquivos `.pfx`/`.p12` e senhas de certificados são validados em memória e cifrados em repouso com **AES-256 (`MultiFernet`)**, suportando rotação sem downtime via `ENCRYPTION_KEY`. Comunicação externa SEFAZ/NFS-e ocorre via **mTLS**. |
| **Gestão de Senhas & Recuperação Segura** | E-mail único e obrigatório por usuário; tokens de redefinição temporários (expiração de 1 hora, uso único via `default_token_generator`); respostas neutras contra enumeração de contas em `/esqueci-senha/`. |
| **Segurança de Containers & Rede Zero-Trust** | Containers de aplicação rodando com usuário não-root (`10001:10001`), filesystem raiz `read_only: true`, `cap_drop: ALL`, `no-new-privileges: true` e limites de memória/PIDs. PostgreSQL e Redis ficam presos em rede Docker `internal: true` sem acesso à internet e sem portas expostas no host. |
| **Proteção de Parsing & Entrada de Arquivos** | XMLs fiscais passam por `defusedxml` (anti-XXE/entity expansion), pacotes `.zip` validam quantidade/tamanho/traversal (anti-ZipBomb/ZipSlip), importações por URL validam resolução DNS contra IPs privados/loopback (anti-SSRF) e logotipos validam assinatura binária (magic-bytes PNG/JPG/WebP). |
| **Ciclo de Vida e Expurgo de Dados (LGPD)** | Remoção de CNPJ/certificado (`excluir_configuracao_completa`) ou exclusão de cliente apaga em cascata banco, XMLs em disco e diretório contábil correspondente, evitando retenção órfã de dados fiscais. |
| **Rastreabilidade & Auditoria** | Todas as requisições HTTP recebem `X-Correlation-ID`; consultas à SEFAZ/NFS-e registram `correlation_id`, cStat e status em `LogConsultaSefaz`; falhas críticas geram log estruturado sem exposição de senhas ou tokens. |

---

## 3. Boas Práticas para Operação em Produção

1. Faça backup regular sem downtime com `.\gerenciar.ps1 backup` (armazenado localmente em `backups/`, fora do Git).
2. Caso um usuário seja desligado de uma empresa cliente, utilize **Desvincular** ou **Bloquear** imediatamente em `/gestao/clientes/<id>/`.
3. Se uma chave de criptografia ou senha de e-mail precisar ser rotacionada, adicione a nova chave na frente da antiga em `ENCRYPTION_KEY=chave_nova,chave_antiga` no `.env` (`MultiFernet` continua lendo os dados antigos e re-criptografa novos registros com a chave principal).
