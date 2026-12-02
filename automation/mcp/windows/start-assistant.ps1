$ErrorActionPreference = 'Stop'
$socCli = (Get-Command codex.cmd -ErrorAction Stop).Source
$socToken = (Get-Content -Raw -LiteralPath (Join-Path $env:USERPROFILE '.soc-lab\mcp-token.txt')).Trim()
if ($socToken -cnotmatch '^[0-9a-f]{64}$') { throw 'Token privado invalido.' }
try {
    $env:SOC_LAB_MCP_TOKEN = $socToken
    & $socCli -C $PSScriptRoot --sandbox read-only --ask-for-approval on-request
} finally {
    Remove-Item Env:SOC_LAB_MCP_TOKEN -ErrorAction SilentlyContinue
}
