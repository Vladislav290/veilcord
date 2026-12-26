/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

export const KILL_SWITCH_RULE = "Veilcord kill switch";
/** sing-box 1.14.11 windows-amd64. Update together with the binary. */
export const SING_BOX_SHA256 = "221A7ECB4E3CAA723F77976ED4E085D625F54D776D1425492AEEF4A90CB814D6";

const literal = (value: string) => `'${value.replaceAll("'", "''")}'`;

interface SupervisorOptions {
    singBox: string;
    sha256: string;
    stopFile: string;
    parentPid: number;
    discordExe: string;
    config: string;
}

/**
 * Runs elevated. The binary is copied to Program Files and hashed there, so nothing without
 * admin rights can swap it. The firewall rule keeps Discord off the physical adapters for as long
 * as Discord is open, including after a tunnel crash.
 */
export function buildSupervisor({ singBox, sha256, stopFile, parentPid, discordExe, config }: SupervisorOptions): string {
    return `$ErrorActionPreference='Stop'
$rule=${literal(KILL_SWITCH_RULE)}
$stop=${literal(stopFile)}
$dir=Join-Path $env:ProgramFiles 'VeilcordTunnel'
$exe=Join-Path $dir 'sing-box.exe'
$p=$null
function Test-Wanted { (Get-Process -Id ${parentPid} -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $stop) }
Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
try {
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item -LiteralPath ${literal(singBox)} -Destination $exe -Force
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne ${literal(sha256.toUpperCase())}) { throw 'hash' }
$nics=@(Get-NetAdapter -Physical | Select-Object -ExpandProperty Name)
New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Block -Program ${literal(discordExe)} -InterfaceAlias $nics | Out-Null
$i=New-Object Diagnostics.ProcessStartInfo $exe,'run -c stdin'
$i.UseShellExecute=$false
$i.CreateNoWindow=$true
$i.RedirectStandardInput=$true
$i.WorkingDirectory=$dir
$p=[Diagnostics.Process]::Start($i)
$p.StandardInput.Write(${literal(config)})
$p.StandardInput.Close()
while (Test-Wanted) { Start-Sleep -Milliseconds 500 }
} finally {
if ($p -and -not $p.HasExited) { $p.Kill(); $p.WaitForExit(5000) | Out-Null }
Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}`;
}

/** Unelevated launcher: shows the UAC prompt and exits non-zero when it is declined. */
export function buildLauncher(script: string): string {
    const encoded = Buffer.from(script, "utf16le").toString("base64");
    return `$ErrorActionPreference='Stop'; Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','${encoded}'`;
}
