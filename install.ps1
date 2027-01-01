#Requires -Version 5.1
<#
.SYNOPSIS
    Installs, upgrades or uninstalls the Shield360 Endpoint management server, Standard or Advanced edition.

.DESCRIPTION
    Without options it shows a menu: install or upgrade the Standard edition, install or upgrade the Advanced
    edition, or uninstall the server. Advanced and uninstalling run their own script from shield360.biz
    (advanced/install.ps1, uninstall.ps1 or advanced/uninstall.ps1), which can also be run directly.

    With any option below, or where no one can answer (a service or -NonInteractive), there is no menu and it
    installs or upgrades the Standard edition:
    1. Checks for Node.js 22.13+ (installs the LTS with winget if it is missing).
    2. Downloads the latest server package and verifies its SHA-256 checksum.
    3. Extracts it to -InstallDir. On upgrade, config.json and the data folder are kept.
    4. Creates a self-signed HTTPS certificate (fresh installs, unless -NoTls).
    5. Registers the server as a SYSTEM scheduled task and opens the firewall port.

    Run from an elevated Windows PowerShell.

.EXAMPLE
    irm https://shield360.biz/install.ps1 | iex

.EXAMPLE
    & ([scriptblock]::Create((irm https://shield360.biz/install.ps1))) -DnsName shield360.corp.local, shield360

.EXAMPLE
    & ([scriptblock]::Create((irm https://shield360.biz/install.ps1))) -InstallDir 'D:\Shield360 Endpoint' -NoTls
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:SystemDrive 'Shield360 Endpoint'),
    [string[]]$DnsName,
    [int]$Port = 8443,
    [switch]$NoTls,
    [switch]$SkipNodeInstall,
    [string]$BaseUrl = 'https://shield360.biz'
)

# What is on this computer. An edition counts as installed only with its program files or service in place.
function Get-Shield360State {
    $state = @{ Standard = $null; Advanced = $null; AdvancedSettings = $false }

    $task = Get-ScheduledTask -TaskName 'Shield360 Server' -TaskPath '\Shield360\' -ErrorAction SilentlyContinue
    $folders = @($(if ($task) { $task.Actions[0].WorkingDirectory }), (Join-Path $env:SystemDrive 'Shield360 Endpoint\server'))
    $server = $folders | Where-Object { $_ -and (Test-Path (Join-Path $_ 'src\server.js')) } | Select-Object -First 1
    if ($server) {
        $version = try { (Get-Content (Join-Path $server 'package.json') -Raw | ConvertFrom-Json).version } catch { '' }
        $state.Standard = @{ Version = $version; Folder = Split-Path $server -Parent }
    }

    $service = Get-CimInstance Win32_Service -Filter "Name = 'Shield360Server'" -ErrorAction SilentlyContinue
    if ($service) {
        $exe = if ($service.PathName -match '^"?(.+?\.exe)') { $Matches[1] }
        $version = if ($exe -and (Test-Path $exe)) { (Get-Item $exe).VersionInfo.ProductVersion }
        $state.Advanced = @{ Version = $version; Folder = $(if ($exe) { Split-Path (Split-Path $exe -Parent) -Parent }) }
    }
    # Also left behind when the server was uninstalled but its settings kept; installing again then reuses them.
    foreach ($folder in @($state.Advanced.Folder, (Join-Path $env:ProgramFiles 'Shield360 Server'), (Join-Path $env:ProgramFiles 'Shield360'))) {
        if ($folder -and (Test-Path (Join-Path $folder 'api\appsettings.Production.json'))) { $state.AdvancedSettings = $true }
    }
    $state
}

function Test-Shield360Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Asks until the answer matches, and gives up after a few tries so that closed input can't loop forever.
function Read-Shield360Answer([string]$Question, [string]$Pattern, [string]$Default) {
    for ($i = 0; $i -lt 5; $i++) {
        $answer = ([string](Read-Host "  $Question")).Trim()
        if (-not $answer) { $answer = $Default }
        if ($answer -match $Pattern) { return $answer }
        Write-Host '  That is not one of the choices.' -ForegroundColor Yellow
    }
    throw 'No valid answer. Nothing was changed.'
}

# Runs another script of this website. $Marker is a name the real script contains, so an error page is never run.
function Invoke-Shield360Script([string]$BaseUrl, [string]$Path, [string]$Marker, [hashtable]$Options) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $text = Invoke-RestMethod -Uri "$BaseUrl/$Path`?t=$([DateTime]::UtcNow.Ticks)" -UseBasicParsing
    if ($text -isnot [string] -or $text -notmatch "function $Marker\b") { throw "$BaseUrl/$Path is not readable. Nothing was changed." }
    & ([scriptblock]::Create($text)) @Options
}

# The menu. Returns what to run: 'standard' for the installer in this script, another script of the website as
# @{ Path; Marker; Options }, or nothing. It runs nothing itself, so that the other script's output reaches the window.
function Invoke-Shield360Menu([string]$BaseUrl) {
    $ErrorActionPreference = 'Stop'
    $BaseUrl = $BaseUrl.TrimEnd('/')
    if (-not (Test-Shield360Admin)) { throw 'Run this from an elevated (Administrator) PowerShell.' }
    $state = Get-Shield360State
    $standard = $state.Standard
    $advanced = $state.Advanced

    Write-Host ''
    Write-Host '  Shield360 Endpoint - server setup' -ForegroundColor DarkYellow
    Write-Host ''
    if ($standard) { Write-Host "  On this computer: Standard edition $($standard.Version) in $($standard.Folder)" }
    if ($advanced) { Write-Host "  On this computer: Advanced edition $($advanced.Version) in $($advanced.Folder)" }
    if (-not $standard -and -not $advanced) { Write-Host '  No Shield360 server is installed on this computer.' }
    Write-Host ''
    Write-Host "    1  $(if ($standard) { 'Upgrade' } else { 'Install' }) the Standard edition"
    Write-Host '       Node.js with a built-in database. The simplest to run.' -ForegroundColor DarkGray
    Write-Host "    2  $(if ($advanced) { 'Upgrade' } else { 'Install' }) the Advanced edition"
    Write-Host '       Adds roles, single sign-on, search, detection rules and incidents. Uses PostgreSQL.' -ForegroundColor DarkGray
    Write-Host '    3  Uninstall the server'
    Write-Host '    Q  Quit'
    Write-Host ''
    $choice = Read-Shield360Answer 'Choose 1, 2, 3 or Q' '^[123q]$' ''

    if ($choice -eq '1') {
        if ($advanced) {
            Write-Host '  The Advanced edition is installed here, and a server runs only one edition. Nothing was changed.' -ForegroundColor Yellow
            Write-Host '  To upgrade it, run this again and choose 2. To replace it, uninstall it first with 3.'
            return
        }
        return 'standard'
    }

    if ($choice -eq '2') {
        # After a move to Advanced the Standard folder is kept for a rollback; that must not stop an upgrade.
        if ($standard -and -not $advanced) {
            Write-Host '  The Standard edition is installed here. Nothing was changed.' -ForegroundColor Yellow
            Write-Host "  To keep its endpoints, users and history, move it across: $BaseUrl/advanced/#move"
            Write-Host '  To start fresh, uninstall it with 3, then run this again and choose 2.'
            return
        }
        $options = @{ BaseUrl = $BaseUrl }
        if (-not $state.AdvancedSettings) {
            Write-Host ''
            Write-Host '  HTTPS keeps passwords private on the network. The certificate is made on this server, so other PCs'
            Write-Host '  show a warning until they trust it.'
            $https = (Read-Shield360Answer 'Use HTTPS? (Y/n)' '^(y|yes|n|no)$' 'y') -match '^y'
            if ($https) { $options.SelfSignedCertificate = $true }
            $port = if ($https) { '8443' } else { '8080' }
            do { $number = [int](Read-Shield360Answer "Port [$port]" '^\d{1,5}$' $port) } until ($number -ge 1 -and $number -le 65535)
            $options.Port = $number
        }
        return @{ Path = 'advanced/install.ps1'; Marker = 'Install-Shield360Advanced'; Options = $options }
    }

    if ($choice -eq '3') {
        $hasAdvanced = $advanced -or $state.AdvancedSettings
        if (-not $standard -and -not $hasAdvanced) {
            Write-Host '  There is no Shield360 server on this computer to uninstall.' -ForegroundColor Yellow
            Write-Host '  To remove the agent from a PC, use the console: Endpoints > select it > Run > Uninstall agent.'
            return
        }
        $which = if ($standard -and $hasAdvanced) { Read-Shield360Answer 'Uninstall which one? 1 = Standard, 2 = Advanced, Q = quit' '^[12q]$' '' } elseif ($standard) { '1' } else { '2' }
        # Each uninstaller says what it removes and asks before it changes anything.
        if ($which -eq '1') { return @{ Path = 'uninstall.ps1'; Marker = 'Uninstall-Shield360Server'; Options = @{} } }
        if ($which -eq '2') { return @{ Path = 'advanced/uninstall.ps1'; Marker = 'Uninstall-Shield360Advanced'; Options = @{} } }
    }
    Write-Host '  Nothing was changed.'
}

# Everything runs inside a function so that a failure stops the installer
# without closing the caller's window (this script is usually run through iex).
function Install-Shield360Server {
    param($InstallDir, $DnsName, $Port, $NoTls, $SkipNodeInstall, $BaseUrl)

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $BaseUrl = $BaseUrl.TrimEnd('/')

    function Step($text) { Write-Host "  > $text" -ForegroundColor Cyan }

    Write-Host ''
    Write-Host '  Shield360 Endpoint - server installer' -ForegroundColor DarkYellow
    Write-Host ''

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this installer from an elevated (Administrator) PowerShell.'
    }

    # This installer runs through iex, which the execution policy does not block, but the .ps1 files it
    # calls below are blocked under the Windows default 'Restricted' policy. Allow scripts for this
    # PowerShell session only; the machine's policy is left unchanged.
    try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop } catch { }
    if ((Get-ExecutionPolicy) -in 'Restricted', 'AllSigned', 'Default') {
        throw ("PowerShell scripts are blocked by an execution policy set through Group Policy ($(Get-ExecutionPolicy)). " +
               'Ask your administrator to allow RemoteSigned for this server, then run the installer again.')
    }

    # ---- Node.js ---------------------------------------------------------------
    Step 'Checking Node.js'
    $node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
    $nodeOk = $false
    if ($node) {
        $v = [version]((& $node --version).TrimStart('v'))
        $nodeOk = $v -ge [version]'22.13.0'
        if (-not $nodeOk) { Write-Host "    Found Node.js $v; 22.13 or later is required." -ForegroundColor Yellow }
    }
    if (-not $nodeOk) {
        $winget = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
        if ($SkipNodeInstall -or -not $winget) {
            throw 'Node.js 22.13+ is required. Install the LTS from https://nodejs.org and run this installer again.'
        }
        Step 'Installing Node.js LTS with winget'
        & $winget install --id OpenJS.NodeJS.LTS --exact --silent --accept-package-agreements --accept-source-agreements
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
        $node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
        if (-not $node) { throw 'Node.js was installed but node.exe is not on PATH yet. Open a new elevated PowerShell and run the installer again.' }
    }
    Write-Host "    Node.js $(& $node --version)"

    # ---- Download and verify ---------------------------------------------------
    # A unique query string makes the website's CDN fetch current files instead of a cached copy,
    # which could otherwise be a few minutes older than latest.json right after a release.
    function Fresh([string]$Path) { "$BaseUrl/download/$Path`?t=$([DateTime]::UtcNow.Ticks)" }

    Step "Fetching release information from $BaseUrl"
    $release = Invoke-RestMethod -Uri (Fresh 'latest.json') -UseBasicParsing
    Write-Host "    Shield360 Endpoint $($release.version) ($([math]::Round($release.size / 1KB)) KB)"

    $tmp = Join-Path $env:TEMP ("shield360-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        Step 'Downloading package'
        for ($attempt = 1; ; $attempt++) {
            $zip = Join-Path $tmp $release.file
            Invoke-WebRequest -Uri (Fresh $release.file) -OutFile $zip -UseBasicParsing
            $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
            if ($hash -eq $release.sha256.ToUpper()) { break }
            if ($attempt -ge 2) {
                throw ("Checksum mismatch for $($release.file). Expected $($release.sha256), got $hash. Nothing was installed. " +
                       'If a new version was published in the last few minutes, wait 10 minutes and run the installer again.')
            }
            Write-Host '    Checksum did not match (release may be updating); retrying in 15 seconds...' -ForegroundColor Yellow
            Start-Sleep -Seconds 15
            $release = Invoke-RestMethod -Uri (Fresh 'latest.json') -UseBasicParsing
        }
        Write-Host '    SHA-256 verified'

        # ---- Extract (keeps config.json and data on upgrade) -------------------
        $serverDir = Join-Path $InstallDir 'server'
        $upgrade = Test-Path (Join-Path $serverDir 'src\server.js')
        if ($upgrade) {
            Step "Upgrading existing installation in $InstallDir"
            Stop-ScheduledTask -TaskName 'Shield360 Server' -TaskPath '\Shield360\' -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        } else {
            Step "Installing to $InstallDir"
        }
        $extract = Join-Path $tmp 'pkg'
        Expand-Archive -Path $zip -DestinationPath $extract -Force
        if (-not (Test-Path $InstallDir)) { New-Item -ItemType Directory $InstallDir | Out-Null }
        # The package never contains config.json or data\, so copying over keeps them.
        Copy-Item -Path (Join-Path $extract '*') -Destination $InstallDir -Recurse -Force
        Get-ChildItem $InstallDir -Recurse -Include *.ps1 | Unblock-File
    } finally {
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    # ---- HTTPS -----------------------------------------------------------------
    # Only a fresh installation (no config.json yet) gets a certificate. An existing configuration is
    # left as it is: a server running plain HTTP behind Cloudflare or another proxy must stay that way.
    $configPath = Join-Path $serverDir 'config.json'
    if (-not $NoTls -and -not (Test-Path $configPath)) {
        Step 'Creating self-signed HTTPS certificate'
        $certArgs = @{ Port = $Port }
        if ($DnsName) { $certArgs.DnsName = $DnsName }
        & (Join-Path $serverDir 'New-Shield360Certificate.ps1') @certArgs
    }

    # ---- Service ---------------------------------------------------------------
    Step 'Registering the server task and firewall rule'
    & (Join-Path $serverDir 'Install-Shield360Server.ps1')

    Write-Host ''
    Write-Host '  Done. Sign in as admin with the password above; you will be asked to set your own password.' -ForegroundColor Green
    Write-Host '  Next: open Deploy agent in the console to enroll your endpoints.'
    Write-Host ''
}

# Options mean the Standard edition, as they always have; so does running where no one can answer.
$options = @($PSBoundParameters.Keys | Where-Object { $_ -ne 'BaseUrl' })
$canAsk = [Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() -match '^-noni')
$choice = if ($options.Count -eq 0 -and $canAsk) { Invoke-Shield360Menu $BaseUrl } else { 'standard' }
if ($choice -is [hashtable]) {
    Invoke-Shield360Script $BaseUrl.TrimEnd('/') $choice.Path $choice.Marker $choice.Options
} elseif ($choice -eq 'standard') {
    $previousPolicy = Get-ExecutionPolicy -Scope Process
    try {
        Install-Shield360Server -InstallDir $InstallDir -DnsName $DnsName -Port $Port -NoTls $NoTls `
            -SkipNodeInstall $SkipNodeInstall -BaseUrl $BaseUrl
    } finally {
        # Put the session's policy back so the caller's window behaves as before.
        try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy $previousPolicy -Force -ErrorAction Stop } catch { }
    }
}
