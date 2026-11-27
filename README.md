# Monitor Fiscal — Plataforma Comercial Multi-Tenant

Plataforma web SaaS para monitoramento automatizado de Documentos Fiscais Eletrônicos (DF-e) junto à **SEFAZ** e ao **Portal Nacional da NFS-e**, projetada com isolamento Multi-Tenant estrito, gestão comercial de licenças, upload web de certificado digital A1 (`.pfx`/`.p12`), suporte Multi-Empresa por usuário, Multi-CNPJ, White-Label e PWA.

Consulte [SECURITY.md](SECURITY.md) para a arquitetura de conformidade (**ISO/IEC 27001**, **OEA** e **LGPD**) e controles anti-vazamento.

---

## Separação de Papéis: Administrador vs. Empresas Clientes

### 1. Administrador da Plataforma (`/gestao/`, canal privado Tailscale)
- Acessa exclusivamente o **Painel Comercial de Licenças**, separado das telas fiscais dos clientes (`ENFORCE_SPLIT_ADMIN=True`).
- Não visualiza documentos fiscais, logs da SEFAZ nem certificados enviados pelos clientes.
- Gerencia:
  - Emissão, renovação (`+30 dias` / `+1 ano`), suspensão e revogação de licenças (`MF-XXXX-XXXX-XXXX-XXXX`).
  - Cotas de CNPJs e usuários por empresa contratante.
  - Criação e vinculação de **usuários a múltiplas empresas** (troca de empresa na barra superior após login).
  - Cadastro/atualização de e-mail dos usuários e disparo de link de redefinição de senha via SMTP.
  - Exclusão limpa de empresa cliente com limpeza de usuários exclusivos e arquivos em disco.

### 2. Empresas Clientes (Canal Público HTTPS)
- Entram por **`/login/`** (aceita usuário ignorando maiúsculas/minúsculas ou e-mail) ou ativam a chave no primeiro acesso via **`/ativar-licenca/`** (e-mail obrigatório).
- Podem redefinir senha com segurança via **`/esqueci-senha/`** (token temporário de 1 hora enviado por SMTP) e gerenciar e-mail/senha em **`/meu-perfil/`**.
- No primeiro acesso sem certificado, são direcionadas automaticamente para **`/fiscal/configuracao/`** para subir seu arquivo A1 `.pfx`/`.p12`.
- Ao excluir um CNPJ/certificado, todos os documentos fiscais, arquivos XML e logs vinculados a ele são removidos de forma atômica (`CASCADE` + limpeza de mídia).

---

## Principais Recursos Fiscais

- **Certificados Digitais A1 & Multi-CNPJ**:
  - Inspeção em memória com `cryptography.x509` (extração de CNPJ ICP-Brasil OID `2.16.76.1.3.3` ou `CommonName`, Razão Social, Emissor e validade; rejeita senhas incorretas e certificados vencidos).
  - Criptografia em repouso **AES-256 (`MultiFernet`)** com rotação de chaves (`ENCRYPTION_KEY`).
- **Schemas Fiscais Suportados**:
  - NF-e (mod. 55), NFC-e (mod. 65), CT-e / CT-e OS (mod. 57/67 — incluindo Complementar `tpCTe=1` e Substituição `tpCTe=3`), MDF-e (mod. 58), Eventos de Cancelamento (`110111`/`110112`), CC-e (`110110`), NFS-e Nacional (SPED), ABRASF e Municipal.
- **Segurança XML / Rede**:
  - Parsing anti-XXE com `defusedxml`, sanitização XML 1.0, anti-SSRF na importação por URL e anti-ZipBomb na importação de pacotes `.zip`.
- **Resiliência SEFAZ**:
  - Retry com backoff exponencial + jitter, trava de concorrência por CNPJ via Redis e cooldown automático para *Consumo Indevido* (`cStat 656`).
- **Exportações & White-Label**:
  - Pacote Contábil `.zip` (`{CNPJ}/{Ano}-{Mes}/{Tipo}/` + planilha resumo `.xlsx`), Excel (`.xlsx`), CSV (`;` UTF-8 BOM) e PDF (`WeasyPrint`).
  - White-Label em `/minha-empresa/` (logotipo validado por magic-bytes, cor primária e nome exibido) + PWA instalável.

---

## Deploy Seguro no Docker (Arquitetura Split-Horizon)

O [docker-compose.yml](docker-compose.yml) executa os serviços totalmente isolados:

- **`mf-db` (PostgreSQL 16)** e **`mf-redis` (Redis 7 com senha)**: presos na rede `mf_internal` (`internal: true`), sem portas expostas no host e sem acesso à internet.
- **`mf-web`, `mf-celery`, `mf-celery-beat`**: usuário não-root (`10001:10001`), sistema de arquivos raiz `read_only: true`, `cap_drop: ALL`, `no-new-privileges: true` e zero bind-mounts do disco do host para dados.
- **`mf-gateway` (Nginx Split-Horizon — [deploy/nginx/gateway.conf](deploy/nginx/gateway.conf))**:
  - **Canal Público (`127.0.0.1:8090` -> `:8080`)**: exposto via **`mf-funnel`** (Tailscale Funnel em userspace isolado com [deploy/tailscale/serve.json](deploy/tailscale/serve.json)) ou via **`mf-tunnel`** (Cloudflare Tunnel com `--profile tunnel`). Bloqueia `/gestao`, `/admin`, `/setup` e `/.` com HTTP `404` na borda e impede login de superuser.
  - **Canal Privado de Gestão (`<TAILSCALE_IP>:8091` -> `:8081`)**: acessível somente na VPN privada do administrador.

### Como Iniciar em Outro Ambiente

```bash
# 1. Copie o modelo e preencha segredos exclusivos de produção (NUNCA versione o .env)
cp .env.example .env

# 2. Suba a stack principal
docker compose up -d --build
```

Use [gerenciar.ps1](gerenciar.ps1) no Windows para operar sem downtime (`status`, `logs`, `backup`, `update`, `restart`, `tunel-teste`).

### SMTP (Redefinição de Senha por E-mail)
Preencha apenas no arquivo `.env` local (nunca faça commit):
```env
EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USE_TLS=True
EMAIL_HOST_USER=
EMAIL_HOST_PASSWORD=
DEFAULT_FROM_EMAIL=
```

---

## Verificação Anti-Vazamento & Testes

Antes de qualquer commit ou release:

```bash
# Auditoria de segredos e informações sigilosas no repositório (também instalada em .git/hooks/pre-commit)
python scripts/verificar_seguranca_repo.py

# Verificação Django e suíte automatizada
python manage.py check
python manage.py test core fiscal --verbosity=2
```
