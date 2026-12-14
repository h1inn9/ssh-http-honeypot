# Sao lưu PostgreSQL từ container honeypot-postgres trên Windows PowerShell
$ErrorActionPreference = "Stop"

$DbUser = "honeypot"
$DbName = "honeypot_db"

if (Test-Path ".env") {
    Get-Content ".env" | ForEach-Object {
        if ($_ -match '^\s*DB_USER=(.+)$') { $DbUser = $Matches[1].Trim() }
        if ($_ -match '^\s*DB_NAME=(.+)$') { $DbName = $Matches[1].Trim() }
    }
}

$BackupDir = "backups"
if (-not (Test-Path $BackupDir)) {
    New-Item -ItemType Directory -Path $BackupDir | Out-Null
}

$Timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
$OutFile = Join-Path $BackupDir "honeypot_$Timestamp.sql"

docker exec honeypot-postgres pg_dump -U $DbUser -d $DbName --clean --if-exists | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Backup created: $OutFile"
