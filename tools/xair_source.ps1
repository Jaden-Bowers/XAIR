<#
.SYNOPSIS
Extract a C/C++ program graph and analysis report using XAIR in WSL.
.DESCRIPTION
Paths supplied to this script can be Windows paths or absolute Linux paths.
Relative paths start in the invoking directory. Paths inside compile_commands.json,
project JSON and compiler flags must already work in WSL. Compilation database
entries are read for their flags. XAIR does not run their build commands.
Requires WSL Python 3.11+, Clang matching xair_clang_cfg, and a directory containing
the Linux xair_clang_cfg and xair_scalar_check executables.
.EXAMPLE
.\tools\xair_source.ps1 -Files .\a.c,.\b.c -Output graph.json -Report summary.json
.EXAMPLE
.\tools\xair_source.ps1 -Commands .\build\compile_commands.json -Queries .\checks.json -Cache .\.cache
.EXAMPLE
.\tools\xair_source.ps1 .\hello.cpp -Flags '-std=c++17' -ToolsDirectory '/home/me/build'
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]] $Files,
    [Alias('CompileCommands', 'CompilationDatabase')]
    [string] $Commands,
    [string] $Project,
    [Alias('Graph')]
    [string] $Output = 'xair-graph.json',
    [string] $Report = 'xair-report.json',
    [string] $Queries,
    [string] $Cache,
    [string] $Store,
    [string] $Models,
    [ValidateRange(1, 32)]
    [int] $Workers = 1,
    [string[]] $Flags,
    [switch] $Tolerant,
    [switch] $Profile,
    [string] $Distribution = 'Ubuntu',
    [Alias('ToolsDir')]
    [string] $ToolsDirectory = '~/.cache/xair-expansion-merge',
    [string] $Clang = 'clang'
)

$ErrorActionPreference = 'Stop'
if (-not ($Files -or $Commands -or $Project)) {
    throw 'Supply -Files, -Commands (compile_commands.json), or -Project.'
}
if (-not (Get-Command wsl.exe -CommandType Application -ErrorAction SilentlyContinue)) {
    throw 'Cannot locate wsl.exe. This launcher requires Windows Subsystem for Linux.'
}
# Pass native argv directly. Do not use a shell to expand paths, flags or JSON.
$wslOptions = @('--distribution', $Distribution, '--exec')
$linuxHome = & wsl.exe @wslOptions printenv HOME
if ($LASTEXITCODE -ne 0 -or -not $linuxHome) {
    throw "Cannot start WSL distribution '$Distribution'. Check wsl.exe --list."
}

function ConvertTo-XairLinuxPath([string] $Value) {
    if (-not $Value) { throw 'A required path was empty.' }
    if ($Value.StartsWith('/')) { return $Value }
    if ($Value.StartsWith('~/')) { return $linuxHome + $Value.Substring(1) }
    $absolute = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Value)
    $converted = & wsl.exe @wslOptions wslpath -a -u $absolute
    if ($LASTEXITCODE -ne 0 -or -not $converted) {
        throw "Cannot convert '$Value' to a Linux path for $Distribution."
    }
    return $converted
}

$module = ConvertTo-XairLinuxPath (Join-Path $PSScriptRoot '..\python')
$tools = (ConvertTo-XairLinuxPath $ToolsDirectory).TrimEnd('/')
$adapter = "$tools/xair_clang_cfg"
$solver = "$tools/xair_scalar_check"
foreach ($tool in @($adapter, $solver)) {
    & wsl.exe @wslOptions test -x $tool
    if ($LASTEXITCODE -ne 0) {
        throw "Missing or non-executable WSL tool '$tool'. Set -ToolsDirectory to the Linux build directory."
    }
}

$graphPath = ConvertTo-XairLinuxPath $Output
$reportPath = ConvertTo-XairLinuxPath $Report
$sources = @(foreach ($file in $Files) { ConvertTo-XairLinuxPath $file })
$inputs = $sources
$options = @{
    commands = $Commands
    project = $Project
    queries = $Queries
    cache = $Cache
    store = $Store
    models = $Models
}
$cli = @('-m', 'xair', '--clang', $Clang, '--clang-cfg', $adapter,
         '--solver', $solver, '--workers', $Workers, '--report', $reportPath,
         '-o', $graphPath)
foreach ($name in $options.Keys) {
    if ($options[$name]) {
        $path = ConvertTo-XairLinuxPath $options[$name]
        $cli += @("--$name", $path)
        $inputs += $path
    }
}
if ($graphPath -ceq $reportPath -or $graphPath -cin $inputs -or $reportPath -cin $inputs) {
    throw 'Choose separate graph and report paths that differ from the input paths.'
}
if ($Tolerant) { $cli += '--tolerant' }
if ($Profile) { $cli += '--profile' }
$cli += $sources
if ($Flags) { $cli += @('--') + $Flags }

# Keep relative include flags anchored in the caller's directory. -P loads the
# package from this checkout instead of a similarly named working-directory file.
& wsl.exe @wslOptions env "PYTHONPATH=$module" python3 -B -P @cli
if ($LASTEXITCODE -ne 0) {
    throw "XAIR analysis failed in $Distribution (exit $LASTEXITCODE). See diagnostics above."
}
Write-Output "Graph saved to $Output"
Write-Output "Report saved to $Report"
