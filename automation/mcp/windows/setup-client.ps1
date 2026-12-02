$ErrorActionPreference = 'Stop'
$socCli = (Get-Command codex.cmd -ErrorAction Stop).Source
$socTokenPath = Join-Path $PSScriptRoot 'mcp-token.txt'
$socPrivateDir = Join-Path $env:USERPROFILE '.soc-lab'
$socSecretPath = Join-Path $socPrivateDir 'mcp-token.txt'
if (-not (Test-Path -LiteralPath $socTokenPath)) { $socTokenPath = $socSecretPath }
$socToken = (Get-Content -Raw -LiteralPath $socTokenPath).Trim()
if ($socToken -cnotmatch '^[0-9a-f]{64}$') { throw 'El token privado no tiene el formato esperado.' }
$socSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
New-Item -ItemType Directory -Force -Path $socPrivateDir | Out-Null
& icacls.exe $socPrivateDir /inheritance:r /grant:r (('*{0}:(OI)(CI)F' -f $socSid)) '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'No se pudieron limitar los permisos de la carpeta privada.' }
if (Test-Path -LiteralPath $socSecretPath) {
    if ((Get-Content -Raw -LiteralPath $socSecretPath).Trim() -cne $socToken) { throw 'Existe otro token privado. No se ha reemplazado.' }
}
Set-Content -LiteralPath $socSecretPath -Value $socToken -Encoding ASCII
& icacls.exe $socSecretPath /inheritance:r /grant:r (('*{0}:F' -f $socSid)) '*S-1-5-18:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'No se pudieron limitar los permisos del secreto.' }
$socExisting = & $socCli mcp list --json
if ($LASTEXITCODE -ne 0) { throw 'No se pudo leer la configuracion MCP existente.' }
$socMatches = @( (($socExisting -join "`n") | ConvertFrom-Json) | Where-Object { $_.name -eq 'soc-lab' } )
if ($socMatches.Count -gt 0) {
    if ($socMatches.Count -ne 1) { throw 'Configuracion soc-lab ambigua.' }
    $socConfig = $socMatches[0]
    if ($socConfig.transport.url -ne 'http://127.0.0.1:8090/mcp' -or $socConfig.transport.bearer_token_env_var -ne 'SOC_LAB_MCP_TOKEN') {
        throw 'Ya existe otra conexion MCP llamada soc-lab. No se ha reemplazado.'
    }
} else {
    & $socCli mcp add soc-lab --url http://127.0.0.1:8090/mcp --bearer-token-env-var SOC_LAB_MCP_TOKEN
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo registrar MCP.' }
}
if ($socTokenPath -ne $socSecretPath) { Remove-Item -LiteralPath $socTokenPath }
Write-Host 'Cliente configurado. Abre el tunel 8090 y utiliza start-assistant.ps1.'
