#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet('Install','Remove','Check')][string]$Action='Check')
$ErrorActionPreference='Stop'
$name='WksTailRoute'
$folder=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Windows Kill Switch'
$target=Join-Path $folder 'WksTailRoute.exe'
$runtime='HKLM:\SYSTEM\CurrentControlSet\Services\WksTailRoute\Runtime'
$sc=Join-Path $env:SystemRoot 'System32\sc.exe'
$service=Get-Service -Name $name -ErrorAction SilentlyContinue
function Get-RouteState {
    $state=Get-ItemProperty -LiteralPath $runtime -ErrorAction SilentlyContinue
    if ($state) { $state.Status }
}
function Assert-RouteCleanup {
    if ((Get-ItemProperty -LiteralPath $runtime -ErrorAction SilentlyContinue).Owner) {
        throw 'The service has pending route cleanup. Keep it installed and check its status.'
    }
}
if ($Action -eq 'Check') {
    if (!$service) { 'Not installed';return }
    $service | Select-Object Name,Status,StartType
    Get-RouteState
    return
}
if ($Action -eq 'Remove') {
    if (!$service) { return }
    $image=(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\WksTailRoute').ImagePath
    if ($image.Trim('"') -ne $target) { throw 'Unexpected service image path.' }
    Stop-Service -Name $name
    Assert-RouteCleanup
    & $sc delete $name
    if ($LASTEXITCODE -ne 0) { throw 'Service removal failed.' }
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target }
    return
}
if ($service -or (Test-Path -LiteralPath $target)) { throw 'Remove the previous installation before installing.' }
$source=Join-Path $PSScriptRoot 'WksTailRoute.exe'
if (!(Test-Path -LiteralPath $source)) { $source=Join-Path (Split-Path $PSScriptRoot -Parent) 'dist\WksTailRoute.exe' }
$hash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
if (!(Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected directory link.' }
$acl=Get-Acl -LiteralPath $folder
$trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {throw 'Unexpected directory owner.'}
foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($ace.AccessControlType -ne 'Allow') { continue }
    $sid=$ace.IdentityReference.Value
    if ($sid -eq 'S-1-3-0' -and ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {continue}
    if ($sid -notin $trusted -and
        (([int]$ace.FileSystemRights -band 0x50000000) -or ($ace.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'))) {
        throw 'Directory writable by a non-administrator.'
    }
}
[IO.File]::Copy($source,$target,$false)
$created=$false
try {
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $hash) {throw 'File verification failed.'}
    New-Service -Name $name -BinaryPathName ('"'+$target+'"') -DisplayName 'Windows Kill Switch - Tailscale routes' -StartupType Automatic -DependsOn BFE -Description 'Keeps AmneziaVPN IPv4 routing while Tailscale uses the physical default interface. Restores owned routes on stop.' | Out-Null
    $created=$true
    & $sc failure $name reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
    if ($LASTEXITCODE -ne 0) {throw 'Unable to configure failure recovery.'}
    Start-Service -Name $name
    Start-Sleep -Seconds 3
    if ((Get-Service -Name $name).Status -ne 'Running') {throw 'Startup failed.'}
    Get-RouteState
} catch {
    if ($created) {
        Stop-Service -Name $name
        Assert-RouteCleanup
        & $sc delete $name
        if ($LASTEXITCODE -ne 0) {throw 'Service cleanup failed.'}
    }
    Remove-Item -LiteralPath $target
    throw
}
