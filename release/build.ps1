<# Builds what is handed out: the portable zip and, if Inno Setup is installed, the installer. Both go to release\out.
   Run it from anywhere:  pwsh release\build.ps1 #>
param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = Join-Path $PSScriptRoot 'out'
$target = Join-Path $root 'target\dist'
$triple = 'x86_64-pc-windows-msvc'
$version = [regex]::Match((Get-Content "$root\Cargo.toml" -Raw), '(?m)^version = "(.+?)"').Groups[1].Value
Set-Location $root

if (-not $SkipBuild) {
    # The C runtime goes in, so that a new Windows needs nothing else. File paths of this PC, which hold a user name, stay out.
    $cargo = $env:CARGO_HOME ? $env:CARGO_HOME : "$HOME\.cargo"
    $rust = (rustc --print sysroot)
    $flags = @('-Ctarget-feature=+crt-static', "--remap-path-prefix=$cargo=cargo", "--remap-path-prefix=$rust=rust", "--remap-path-prefix=$root=netsonde")
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
    # A target of its own keeps these settings away from build scripts.
    cargo build --release --locked --offline -p netsonde --target $triple --target-dir $target
    if ($LASTEXITCODE) { throw 'The build failed' }
    Remove-Item Env:CARGO_ENCODED_RUSTFLAGS
}
$exe = "$target\$triple\release\netsonde.exe"

# Nothing personal may be in it.
$bytes = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($exe))
foreach ($word in "\Users\$env:USERNAME", "/Users/$env:USERNAME", $env:COMPUTERNAME) {
    if ($bytes.Contains($word) -or $bytes.Contains(($word.ToCharArray() -join "`0"))) { throw "The program holds '$word'" }
}
# Nor anything of Nmap, whose licence would then apply to all of it. These are names from its lists.
foreach ($word in 'Shenzhen ViewAt', 'Cognitec Systems', 'nmap-service-probes') { if ($bytes.Contains($word)) { throw "The program holds a part of Nmap: '$word'" } }
if ($bytes.Contains('VCRUNTIME140')) { throw 'The program still needs the Visual C++ runtime' }

New-Item -ItemType Directory -Force $out | Out-Null
& "$PSScriptRoot\licences.ps1" -To "$out\Licences.txt" -Triple $triple

# Portable: a folder that can be put anywhere, also on a stick.
$name = "netsonde-$version-windows-x64"
$stage = "$out\stage\Netsonde"
if (Test-Path "$out\stage") { Remove-Item "$out\stage" -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item $exe, "$out\Licences.txt" $stage
Copy-Item "$PSScriptRoot\portable.txt" $stage
Compress-Archive "$out\stage\Netsonde" "$out\$name-portable.zip" -Force
Remove-Item "$out\stage" -Recurse -Force

$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe", "$env:ProgramFiles\Inno Setup 7\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($iscc) {
    & $iscc /Q "/DVersion=$version" "/DProgram=$exe" "/DLicences=$out\Licences.txt" "/DOut=$out" "/DName=$name-setup" "$PSScriptRoot\netsonde.iss"
    if ($LASTEXITCODE) { throw 'The installer could not be made' }
} else { Write-Warning 'Inno Setup was not found, so no installer was made' }

# So that people can check their download.
Get-ChildItem $out -File | Where-Object Name -like "$name*" | ForEach-Object { "$((Get-FileHash $_ -Algorithm SHA256).Hash.ToLower())  $($_.Name)" } | Set-Content "$out\SHA256SUMS.txt"
Get-ChildItem $out -File | Select-Object Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table | Out-String | Write-Host
