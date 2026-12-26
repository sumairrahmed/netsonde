<# Writes the licence texts of everything that is in the program into one file. #>
param([string]$To, [string]$Triple = 'x86_64-pc-windows-msvc')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$meta = cargo metadata --format-version 1 --offline --locked --filter-platform $Triple --manifest-path "$root\Cargo.toml" | ConvertFrom-Json -Depth 64
$used = [Collections.Generic.HashSet[string]]::new()
cargo tree -p netsonde --offline --locked --target $Triple --edges normal --prefix none --format '{p}' --manifest-path "$root\Cargo.toml" | ForEach-Object { if ($_ -match '^(\S+) v(\S+)') { [void]$used.Add("$($Matches[1]) $($Matches[2])") } }
$texts = [ordered]@{}; $without = @(); $list = @()
function Add-Text($who, $text) { $t = ($text -replace "`r", '').Trim(); $key = $t -replace '\s+', ' '; if (-not $texts.Contains($key)) { $texts[$key] = @{ text = $t; who = [Collections.Generic.List[string]]::new() } }; if (-not $texts[$key].who.Contains($who)) { $texts[$key].who.Add($who) } }
foreach ($p in $meta.packages | Sort-Object name, version) {
    $id = "$($p.name) $($p.version)"
    if (-not $used.Contains($id) -or -not $p.source) { continue }
    $list += "$id`t$($p.license)"
    $home_ = Split-Path $p.manifest_path
    $files = @(Get-ChildItem $home_ -File | Where-Object Name -match '^(LICEN[SC]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|PATENTS)')
    if ($p.license_file) { $f = Join-Path $home_ $p.license_file; if (Test-Path $f) { $files += Get-Item $f } }
    if (-not $files) { $without += "$id`t$($p.license)`t$($p.authors -join ', ')"; continue }
    foreach ($f in $files | Sort-Object FullName -Unique) { Add-Text $id (Get-Content $f -Raw) }
}
Add-Text 'Lucide icons' (Get-Content "$root\crates\app\assets\icons\LICENSE-LUCIDE" -Raw)
$rule = '=' * 100
$o = [Text.StringBuilder]::new()
[void]$o.AppendLine("$((Get-Content "$root\NOTICE" -Raw).Trim())`n`nNetsonde is licensed under the Apache License 2.0:`n`n$((Get-Content "$root\LICENSE" -Raw).TrimEnd())`n`n$rule`n")
[void]$o.AppendLine("Netsonde includes the work of others. This file names it and holds the licences it came with.`n")
[void]$o.AppendLine("SQLite is in the public domain. The Rust standard library is under MIT or Apache-2.0.`n")
[void]$o.AppendLine("Libraries`n"); $list | ForEach-Object { [void]$o.AppendLine("  $($_ -replace "`t", '  ')") }
if ($without) { [void]$o.AppendLine("`nThese name their licence but come without its text. The texts of the same licences are below.`n"); $without | ForEach-Object { [void]$o.AppendLine("  $($_ -replace "`t", '  ')") } }
foreach ($t in $texts.Values) { [void]$o.AppendLine("`n$rule`n$($t.who -join ', ')`n$rule`n`n$($t.text)") }
[IO.File]::WriteAllText($To, ($o.ToString() -replace "`r?`n", "`r`n"))
Write-Host "$($list.Count) libraries, $($texts.Count) texts, $($without.Count) without a text of their own"
