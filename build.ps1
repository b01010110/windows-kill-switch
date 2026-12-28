[CmdletBinding()]
param([switch]$Test, [switch]$Package)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    $fx = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
    $compiler = Join-Path $fx 'csc.exe'
    $common = @('/nologo','/platform:x64','/optimize+','/codepage:65001','/warnaserror+',
        '/reference:System.Management.dll','/reference:System.ServiceProcess.dll','src\ConnectionMonitor.cs','src\ContainerPolicy.cs','src\Policy.cs','src\Native.cs','src\Engine.cs','src\Zyxel.cs','src\Independent.cs','src\Tailscale.cs','src\TailDirect.cs','src\Adapters.cs')
    $gui = @('/resource:src\Main.xaml,Main.xaml','/resource:src\AdapterRow.xaml,AdapterRow.xaml','src\AdapterRow.cs', "/reference:$fx\WPF\WindowsBase.dll",
        "/reference:$fx\WPF\PresentationCore.dll", "/reference:$fx\WPF\PresentationFramework.dll",
        '/reference:System.Xaml.dll','src\Desktop.cs','src\EditorSettings.cs','/resource:obj\KillSwitch.ico,App.ico')
    $elevated = @('/target:winexe','/win32manifest:src\admin.manifest')
    New-Item -ItemType Directory -Path dist -Force | Out-Null

    New-Item -ItemType Directory -Path obj -Force | Out-Null
    & $compiler /nologo /platform:x64 /warnaserror+ /reference:System.Xaml.dll /out:obj\MakeIcon.exe "/reference:$fx\WPF\WindowsBase.dll" "/reference:$fx\WPF\PresentationCore.dll" tools\MakeIcon.cs
    if ($LASTEXITCODE -ne 0) { throw 'Icon compiler failed' }
    & .\obj\MakeIcon.exe
    if ($LASTEXITCODE -ne 0) { throw 'Icon rendering failed' }

    function Build-Executable([string]$OutputPath, [string[]]$Options) {
        & $compiler "/out:$OutputPath" @Options @common
        if ($LASTEXITCODE -ne 0) { throw "Build failed for $OutputPath" }
    }
    Build-Executable 'dist\wks.exe' @('src\Cli.cs')
    Build-Executable 'dist\Recovery.exe' ($elevated + 'src\Recovery.cs')
    Build-Executable 'dist\KillSwitch.exe' ($elevated + $gui + '/win32icon:obj\KillSwitch.ico')
    Build-Executable 'dist\WksTailRoute.exe' @('src\TailRouteService.cs')
    if ($Test) {
        Build-Executable 'obj\Tests.exe' ($gui + @('src\Cli.cs','tests\Tests.cs','src\TailRouteService.cs','/main:KillSwitch.Tests'))
        & .\obj\Tests.exe
        if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
    }
    if ($Package) {
        Compress-Archive -LiteralPath @('dist\KillSwitch.exe','dist\Recovery.exe','dist\wks.exe','dist\WksTailRoute.exe','tools\TailRouteService.ps1','README.md','LICENSE') -DestinationPath 'dist\Windows-Kill-Switch-x64.zip' -Force
    }
} finally { Pop-Location }
