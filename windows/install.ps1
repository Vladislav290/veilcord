# Points the installed Discord at this fork. -Uninstall puts the previous loader back.
param(
    [switch]$Uninstall,
    [string]$Discord = (Join-Path $env:LOCALAPPDATA 'Discord'),
    [string]$Data = (Join-Path $env:APPDATA 'Veilcord')
)
$ErrorActionPreference = 'Stop'

$app = Get-ChildItem $discord -Directory -Filter 'app-*' |
    Where-Object { Test-Path "$($_.FullName)\Discord.exe" } |
    Sort-Object { [version]($_.Name -replace '^app-') } | Select-Object -Last 1
if (-not $app) { throw 'Discord не найден' }
$loader = Join-Path $app.FullName 'resources\app.asar'
$original = Join-Path $app.FullName 'resources\_app.asar'
$backup = Join-Path $data 'previous-loader.js'

if (Get-Process Discord -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Discord\*" }) { throw 'Сначала закрой Discord полностью, в том числе в трее' }

if ($Uninstall) {
    if (Test-Path $backup) { Copy-Item $backup "$loader\index.js" -Force; 'Вернул прежний мод' }
    elseif (Test-Path $original) { Remove-Item $loader -Recurse -Force; Move-Item $original $loader; 'Вернул обычный Discord' }
    return
}

New-Item -ItemType Directory -Force "$data\app", "$data\tunnel\tor", "$data\settings" | Out-Null
Copy-Item "$PSScriptRoot\src\dist\desktop\*" "$data\app" -Recurse -Force
Copy-Item "$PSScriptRoot\tools\tor\tor\*" "$data\tunnel\tor" -Recurse -Force
Copy-Item "$PSScriptRoot\tools\tor\data" "$data\tunnel\tor" -Recurse -Force
Copy-Item (Get-ChildItem "$PSScriptRoot\tools\singbox" -Recurse -Filter sing-box.exe).FullName "$data\tunnel" -Force

# Keep the settings of the mod that was installed before. The old folder stays untouched.
$old = Join-Path $env:APPDATA 'Equicord\settings'
foreach ($file in 'settings.json', 'quickCss.css') {
    if ((Test-Path "$old\$file") -and -not (Test-Path "$data\settings\$file")) { Copy-Item "$old\$file" "$data\settings\$file" }
}

$patcher = (Join-Path $data 'app\patcher.js') | ConvertTo-Json
if (Test-Path $loader -PathType Container) {
    $current = Get-Content "$loader\index.js" -Raw
    if (-not $current.Contains($patcher)) { [IO.File]::WriteAllText($backup, $current) }
} else {
    Move-Item $loader $original
    New-Item -ItemType Directory $loader | Out-Null
    Set-Content "$loader\package.json" '{"name":"discord","main":"index.js"}' -NoNewline -Encoding ascii
}
[IO.File]::WriteAllText("$loader\index.js", "require($patcher);")
"Готово: $($app.Name) теперь запускает Veilcord"
