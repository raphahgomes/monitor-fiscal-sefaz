"""
Auditor de Segurança do Repositório (Anti-Vazamento de Segredos / ISO 27001 / OEA).

Verifica arquivos rastreados e não ignorados pelo Git contra:
  1. Extensões/arquivos sigilosos (.env, .pfx, .p12, .pem, .key, .sqlite3, .sql, .zip)
  2. Padrões de credenciais, chaves privadas, tokens, IPs Tailscale reais e e-mails/senhas de produção.

Uso:
  python scripts/verificar_seguranca_repo.py
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_FILES = {
    '.env',
    'db.sqlite3',
}

FORBIDDEN_EXTENSIONS = {
    '.pfx',
    '.p12',
    '.pem',
    '.key',
    '.crt',
    '.cer',
    '.der',
    '.jks',
    '.sqlite',
    '.sqlite3',
    '.sql',
    '.dump',
    '.bak',
}

SECRET_PATTERNS = [
    ('Chave privada PEM/RSA/EC', re.compile(r'-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE KEY-----')),
    ('Token GitHub', re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b')),
    ('Chave AWS Access Key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('Chave Auth Tailscale', re.compile(r'\btskey-[A-Za-z0-9_-]{10,}\b')),
    ('IP CGNAT Tailscale real (100.64.0.0/10)', re.compile(r'\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b')),
    ('Domínio Tailscale tailnet real', re.compile(r'\btail[0-9a-f]{4,}\.ts\.net\b', re.IGNORECASE)),
    ('Senha SMTP preenchida em arquivo versionado', re.compile(r'^EMAIL_HOST_PASSWORD=\S+', re.MULTILINE)),
    ('ENCRYPTION_KEY preenchida em arquivo versionado', re.compile(r'^ENCRYPTION_KEY=\S+', re.MULTILINE)),
    ('SECRET_KEY real Django', re.compile(r'^SECRET_KEY=django-insecure-\S+', re.MULTILINE)),
    ('E-mail pessoal/Gmail real', re.compile(r'[A-Za-z0-9._%+-]+@gmail\.com\b', re.IGNORECASE)),
    ('Menção interna legada', re.compile(r'\bTSC-Processos\b|\btsc-express\b', re.IGNORECASE)),
]

TEXT_EXTENSIONS = {
    '.py', '.html', '.txt', '.md', '.yml', '.yaml', '.conf',
    '.json', '.sh', '.ps1', '.example', '.js', '.css', '',
}


def listar_arquivos_git() -> list[Path]:
    out = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard'],
        cwd=ROOT,
        text=True,
    )
    arquivos = []
    for line in out.splitlines():
        rel = line.strip()
        if not rel or rel == 'scripts/verificar_seguranca_repo.py':
            continue
        p = ROOT / rel
        if p.is_file():
            arquivos.append(p)
    return arquivos


def main() -> int:
    try:
        arquivos = listar_arquivos_git()
    except subprocess.CalledProcessError as exc:
        print(f'[ERRO] Falha ao consultar Git: {exc}', file=sys.stderr)
        return 2

    violacoes: list[str] = []

    for path in arquivos:
        rel = path.relative_to(ROOT).as_posix()
        nome_lower = path.name.lower()
        suffix_lower = path.suffix.lower()

        if nome_lower in FORBIDDEN_FILES or nome_lower.startswith('.env.') and nome_lower != '.env.example':
            violacoes.append(f'{rel}: arquivo de ambiente sensível não deve ser versionado')
            continue

        if suffix_lower in FORBIDDEN_EXTENSIONS:
            violacoes.append(f'{rel}: extensão sensível proibida ({suffix_lower})')
            continue

        if suffix_lower not in TEXT_EXTENSIONS:
            continue

        try:
            conteudo = path.read_text(encoding='utf-8', errors='ignore')
        except OSError as exc:
            violacoes.append(f'{rel}: erro ao ler arquivo ({exc})')
            continue

        for desc, regex in SECRET_PATTERNS:
            for match in regex.finditer(conteudo):
                linha = conteudo[: match.start()].count('\n') + 1
                violacoes.append(f'{rel}:{linha}: possível vazamento detectado ({desc})')

    if violacoes:
        print('=== FALHA NA AUDITORIA ANTI-VAZAMENTO ===', file=sys.stderr)
        for v in violacoes:
            print(f' - {v}', file=sys.stderr)
        return 1

    print(f'OK: {len(arquivos)} arquivo(s) verificados. Zero segredos ou informações sigilosas detectadas.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
