<# Makes the installer: the program, behind it the licence texts, the length of both and a mark. crates\setup reads it. #>
param([Parameter(Mandatory)][string]$Program, [Parameter(Mandatory)][string]$Licences, [Parameter(Mandatory)][string]$To)
$ErrorActionPreference = 'Stop'
$file = [IO.File]::Create($To)
try {
    $sizes = foreach ($part in $Program, $Licences) { $bytes = [IO.File]::ReadAllBytes($part); $file.Write($bytes, 0, $bytes.Length); $bytes.LongLength }
    foreach ($size in $sizes) { $file.Write([BitConverter]::GetBytes([uint64]$size), 0, 8) }
    $file.Write([Text.Encoding]::ASCII.GetBytes('netsonde-package'), 0, 16)
} finally { $file.Dispose() }
