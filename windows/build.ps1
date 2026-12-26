# Builds the fork into src\dist. Uses only the portable tools in .\tools.
$ErrorActionPreference = 'Stop'
$node = (Get-ChildItem "$PSScriptRoot\tools\node" -Directory | Select-Object -First 1).FullName
$env:PATH = "$node;$PSScriptRoot\tools\mingit\cmd;$PSScriptRoot\tools\pnpm;$env:PATH"
$env:EQUICORD_REMOTE = 'local/veilcord'
Push-Location "$PSScriptRoot\src"
try {
    node --require=./scripts/suppressExperimentalWarnings.js scripts/build/build.mjs --disable-updater
    if ($LASTEXITCODE) { throw 'build failed' }
} finally { Pop-Location }
