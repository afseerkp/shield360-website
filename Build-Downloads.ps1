#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the files served from https://shield360.biz/download/ (the standard edition).

.DESCRIPTION
    Packages the standard edition's Node server and agent into
    download\shield360-endpoint-<version>-<fingerprint>.zip, copies the agent scripts for offline
    download, and writes latest.json and SHA256SUMS.txt. install.ps1 reads latest.json to find and
    verify the package.

    The Node server is no longer on the shield360 repository's main branch. Its files come from a
    git ref (by default the standard-v1.12.0 tag) of the repository this folder sits in, taken with
    git archive. Only committed files are packaged, so never server\config.json (enrollment token,
    TLS passphrase), server\data\ (database, admin password, certificates, definitions) or
    node_modules. For a standard edition fix, branch from the tag, commit, tag the new version and
    pass that tag with -Ref.

    Run it after every standard edition release, then upload the whole Website folder.

.EXAMPLE
    .\Build-Downloads.ps1

.EXAMPLE
    .\Build-Downloads.ps1 -Ref standard-v1.12.1
#>
[CmdletBinding()]
param(
    # Tag or commit of the shield360 repository to build the standard edition from.
    [string]$Ref = 'standard-v1.12.0'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$repo = Split-Path $PSScriptRoot -Parent
$out = Join-Path $PSScriptRoot 'download'

# The committed files at $Ref, extracted to a temporary folder that the package is built from.
$root = Join-Path ([IO.Path]::GetTempPath()) 'shield360-standard-build'
$archive = "$root.zip"
if (Test-Path $root) { Remove-Item $root -Recurse -Force }
& git -C $repo archive --format=zip -o $archive "$Ref^{commit}" -- README.md TESTING.md agent server
if ($LASTEXITCODE) { throw "git archive of '$Ref' failed in $repo" }
[IO.Compression.ZipFile]::ExtractToDirectory($archive, $root)
Remove-Item $archive -Force
$version = (Get-Content (Join-Path $root 'server\package.json') -Raw | ConvertFrom-Json).version

$include = @(
    'README.md', 'TESTING.md',
    'agent\*.ps1',
    'server\package.json', 'server\*.ps1',
    'server\src\*', 'server\public\*'
)

# Keep the newest previous package: a browser or CDN may still serve the old latest.json for a few
# minutes after a release, and its download link must keep working.
$previous = Get-ChildItem $out -Filter 'shield360-endpoint-*.zip' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$keep = $null
if ($previous) { $keep = Join-Path $env:TEMP $previous.Name; Copy-Item $previous.FullName $keep -Force }

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory (Join-Path $out 'agent') -Force | Out-Null

$files = foreach ($pattern in $include) {
    Get-ChildItem (Join-Path $root $pattern) -File -Recurse:($pattern -like '*\*\*')
}
$files = $files | Sort-Object FullName -Unique
foreach ($f in $files) {
    $rel = $f.FullName.Substring($root.Length + 1)
    if ($rel -match '^server\\(data|node_modules)\\' -or $rel -eq 'server\config.json') { throw "Refusing to package $rel" }
}

$buildPath = Join-Path $out 'build.zip'
$zip = [IO.Compression.ZipFile]::Open($buildPath, 'Create')
try {
    foreach ($f in $files) {
        # Forward slashes so the archive extracts correctly everywhere.
        $entry = $f.FullName.Substring($root.Length + 1).Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $entry, 'Optimal') | Out-Null
    }
} finally { $zip.Dispose() }

# Every build gets a unique name (version + content fingerprint). A file name is never reused for
# different content, so a CDN can never serve a cached package that doesn't match latest.json.
$fingerprint = (Get-FileHash $buildPath -Algorithm SHA256).Hash.Substring(0, 8).ToLower()
$zipName = "shield360-endpoint-$version-$fingerprint.zip"
$zipPath = Join-Path $out $zipName
Move-Item $buildPath $zipPath
if ($keep -and (Split-Path $keep -Leaf) -ne $zipName) { Move-Item $keep (Join-Path $out (Split-Path $keep -Leaf)) }
elseif ($keep) { Remove-Item $keep -Force }

Copy-Item (Join-Path $root 'agent\*.ps1') (Join-Path $out 'agent')
# Served as https://shield360.biz/uninstall.ps1 (irm ... | iex), next to install.ps1.
Copy-Item (Join-Path $root 'server\Uninstall-Shield360Server.ps1') (Join-Path $PSScriptRoot 'uninstall.ps1') -Force
Remove-Item $root -Recurse -Force

$sums = Get-ChildItem $out -File -Recurse | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($out.Length + 1).Replace('\', '/')
    '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $rel
}
foreach ($s in 'install.ps1', 'uninstall.ps1') {
    $sums += '{0}  ../{1}' -f (Get-FileHash (Join-Path $PSScriptRoot $s) -Algorithm SHA256).Hash.ToLower(), $s
}
[IO.File]::WriteAllLines((Join-Path $out 'SHA256SUMS.txt'), $sums)

$zipItem = Get-Item $zipPath
$latest = [ordered]@{
    version  = $version
    file     = $zipName
    size     = $zipItem.Length
    sha256   = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
    released = (Get-Date).ToString('yyyy-MM-dd')
}
[IO.File]::WriteAllText((Join-Path $out 'latest.json'), ($latest | ConvertTo-Json))

# Lets the website show the current version and checksum without a build step.
$js = "window.SHIELD360_RELEASE = $($latest | ConvertTo-Json -Compress);"
[IO.File]::WriteAllText((Join-Path $out 'latest.js'), $js)

Write-Host "Built $zipName ($([math]::Round($zipItem.Length / 1KB)) KB, $($files.Count) files) in $out" -ForegroundColor Green
