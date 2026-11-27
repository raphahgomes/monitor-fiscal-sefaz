param(
    [Parameter(Position = 0)]
    [ValidateSet('status', 'logs', 'backup', 'update', 'tunel-teste', 'restart')]
    [string]$Acao = 'status',
    [string]$Servico = ''
)

Set-Location $PSScriptRoot

switch ($Acao) {
    'status' {
        docker compose ps
    }
    'logs' {
        if ($Servico) {
            docker compose logs -f --tail=100 $Servico
        } else {
            docker compose logs -f --tail=80 gateway web celery
        }
    }
    'backup' {
        New-Item -ItemType Directory -Force -Path ".\backups" | Out-Null
        $ts = Get-Date -Format "yyyyMMdd_HHmmss"
        $out = ".\backups\monitor_fiscal_$ts.sql"
        Write-Host "Gerando backup em $out (sem downtime)..."
        $envMap = @{}
        Get-Content .env | ForEach-Object {
            if ($_ -match '^\s*([^#=]+?)\s*=\s*(.*)\s*$') { $envMap[$Matches[1]] = $Matches[2] }
        }
        $dbUser = if ($envMap['DB_USER']) { $envMap['DB_USER'] } else { 'mf_app' }
        $dbName = if ($envMap['DB_NAME']) { $envMap['DB_NAME'] } else { 'monitor_fiscal' }
        docker compose exec -T db pg_dump -U $dbUser $dbName > $out
        Write-Host "Backup concluído: $out"
    }
    'update' {
        Write-Host "Reconstruindo e atualizando containers (zero hard-reset de banco)..."
        docker compose up -d --build
        docker compose ps
    }
    'restart' {
        docker compose restart gateway web celery celery-beat
    }
    'tunel-teste' {
        Write-Host "Iniciando túnel público temporário Cloudflare apontando para 127.0.0.1:8090..."
        Write-Host "Rotas /gestao, /admin e /setup continuam bloqueadas com 404 na internet!"
        cloudflared tunnel --url http://127.0.0.1:8090
    }
}
