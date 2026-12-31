#Requires -Version 5.1
<#
.SYNOPSIS
    Uninstalls the Shield360 Endpoint Advanced server from this machine.

.DESCRIPTION
    Stops and removes the "Shield360 Server" and "Shield360 Worker" services, the update task and the firewall rule.
    The program folder is kept unless you agree to delete it: its settings hold the database connection, which a
    reinstall needs to carry on with the same data. The PostgreSQL database and the server's data folder are never
    touched.

    Uninstall the agents from the console first (Endpoints > select all > Run > Uninstall agent):
    once the server is gone, agents can no longer be managed or removed remotely.

    Run from an elevated Windows PowerShell.

.PARAMETER DeleteFiles
    Delete the program folder too, including the settings with the database connection.
.PARAMETER Force
    Do not ask questions (without -DeleteFiles, the program folder is kept).

.EXAMPLE
    irm https://shield360.biz/advanced/uninstall.ps1 | iex

.EXAMPLE
    & ([scriptblock]::Create((irm https://shield360.biz/advanced/uninstall.ps1))) -DeleteFiles -Force
#>
[CmdletBinding()]
param(
    [switch]$DeleteFiles,
    [switch]$Force
)

# Everything runs inside a function so that a failure stops the uninstaller
# without closing the caller's window (this script is usually run through iex).
function Uninstall-Shield360Advanced {
    param($DeleteFiles, $Force)

    $ErrorActionPreference = 'Stop'
    $services = 'Shield360Worker', 'Shield360Server'   # the worker stops first, so nothing writes while the API goes down
    $updateTask = @{ TaskPath = '\Shield360\'; TaskName = 'Shield360 Server Update' }

    Write-Host ''
    Write-Host '  Shield360 Endpoint Advanced - server uninstaller' -ForegroundColor DarkYellow
    Write-Host ''
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this uninstaller from an elevated (Administrator) PowerShell.'
    }

    # The install folder is read from the service, so a server installed with -InstallDir is found too.
    # The default folder covers a second run, after the services are already gone.
    $service = Get-CimInstance Win32_Service -Filter "Name = 'Shield360Server'"
    $installDir = Join-Path $env:ProgramFiles 'Shield360 Server'
    if ($service -and $service.PathName -match '^"?(.+)\\api\\Shield360\.Api\.exe') { $installDir = $Matches[1] }
    $settingsFile = Join-Path $installDir 'api\appsettings.Production.json'
    $hasFiles = Test-Path -LiteralPath $settingsFile
    if (-not $service -and -not $hasFiles) { throw 'No Shield360 Endpoint Advanced server was found on this machine.' }
    Write-Host "  Found Shield360 server in $installDir"

    $dataDir = Join-Path $env:ProgramData 'Shield360 Server'
    if ($hasFiles) {
        try { $saved = (Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json).Shield360.Agents.DataDirectory; if ($saved) { $dataDir = $saved } } catch { }
    }

    if (-not $Force) {
        Write-Host ''
        Write-Host '  Uninstall the agents first: Endpoints > select all > Run > Uninstall agent. Once the server is' -ForegroundColor Yellow
        Write-Host '  removed, agents that are still installed keep running but can no longer be managed.' -ForegroundColor Yellow
        if ((Read-Host '  Uninstall the server now? (y/N)') -notmatch '^(y|yes)$') { Write-Host '  Cancelled. Nothing was changed.'; return }
        if ($hasFiles -and -not $DeleteFiles) {
            Write-Host ''
            Write-Host '  The program folder holds the settings with the database connection. Keep it to reinstall onto the same data.'
            $DeleteFiles = (Read-Host '  Delete the program folder too? (y/N)') -match '^(y|yes)$'
        }
    }

    Write-Host '  > Removing the services'
    foreach ($name in $services) {
        if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { continue }
        Stop-Service -Name $name -Force
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not remove the service $name (sc.exe exit code $LASTEXITCODE)." }
    }

    Write-Host '  > Removing the update task and firewall rule'
    if (Get-ScheduledTask @updateTask -ErrorAction SilentlyContinue) { Unregister-ScheduledTask @updateTask -Confirm:$false }
    Remove-NetFirewallRule -DisplayName 'Shield360 Server' -ErrorAction SilentlyContinue

    # An early preview installed the server into the agent's own folder; deleting that would break the agent.
    $sharedWithAgent = Test-Path -LiteralPath (Join-Path $installDir 'Shield360Agent.ps1')
    $deleted = $false
    if ($DeleteFiles -and $hasFiles -and -not $sharedWithAgent) {
        Write-Host "  > Deleting $installDir"
        Set-Location $env:SystemRoot   # never delete the folder we are standing in
        Remove-Item -LiteralPath $installDir -Recurse -Force
        $deleted = $true
    }

    Write-Host ''
    Write-Host '  Shield360 Endpoint Advanced server uninstalled.' -ForegroundColor Green
    if ($hasFiles -and -not $deleted) {
        Write-Host "  Kept: $installDir$(if ($DeleteFiles) { ' (the Shield360 agent uses this folder too)' })"
    }
    Write-Host "  Kept: $dataDir"
    Write-Host '  Kept: the PostgreSQL database. Drop it yourself, after a backup, if you no longer need the data.'
    Write-Host ''
}

Uninstall-Shield360Advanced -DeleteFiles $DeleteFiles -Force $Force
