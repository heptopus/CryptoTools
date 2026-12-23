# build.ps1 — перебудовує два рядки "powershell ... -EncodedCommand" в agecr.cmd
# з вихідних текстів src\encrypt.ps1 і src\decrypt.ps1.
# Вшитий ключ, який уже є в agecr.cmd, зберігається.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File src\build.ps1 [шлях\до\agecr.cmd]
#
param([string]$Target)
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
if (-not $Target) { $Target = Join-Path (Split-Path $src -Parent) 'agecr.cmd' }
$Target = [System.IO.Path]::GetFullPath($Target)
$utf8 = New-Object System.Text.UTF8Encoding $false
$lineRx = '(?m)^([ \t]*powershell(?:\.exe)?\b[^\r\n]*?-EncodedCommand[ \t]+)([A-Za-z0-9+/=]+)([ \t]*)(?=\r?$)'
$idRx   = "(?s)(\`$identity = @'\r?\n)(.*?)(\r?\n'@)"

function Pack([string]$s) {
    # Прибирає рядки-коментарі (крім міток #AGECR-) поза here-string і кодує в UTF-16LE base64.
    $out = New-Object System.Collections.Generic.List[string]
    $inHere = $false
    foreach ($l in ($s -replace "`r", '') -split "`n") {
        if ($inHere) { $out.Add($l); if ($l -eq "'@") { $inHere = $false }; continue }
        if ($l -match "@'\s*$") { $inHere = $true; $out.Add($l); continue }
        if ($l -match '^\s*#' -and $l -notmatch '^#AGECR-') { continue }
        if ($l.Trim() -eq '') { continue }
        $out.Add($l)
    }
    [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes(($out -join "`n") + "`n"))
}
function Unpack([string]$b) { [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b)) }

$text = [System.IO.File]::ReadAllText($Target, [System.Text.Encoding]::UTF8)
$encSrc = [System.IO.File]::ReadAllText((Join-Path $src 'encrypt.ps1'), [System.Text.Encoding]::UTF8)
$decSrc = [System.IO.File]::ReadAllText((Join-Path $src 'decrypt.ps1'), [System.Text.Encoding]::UTF8)

$found = @{}
foreach ($m in [regex]::Matches($text, $lineRx)) {
    $code = Unpack $m.Groups[2].Value
    if ($code -match '#AGECR-ENCRYPT') { $found['E'] = $m }
    elseif ($code -match '#AGECR-DECRYPT') { $found['D'] = $m; $found['Dcode'] = $code }
}
if (-not $found['E'] -or -not $found['D']) { throw "Encrypt/decrypt lines with #AGECR- markers not found in $Target" }

# Перенести вшитий ключ зі старого рядка розшифрування в новий код.
$old = [regex]::Match($found['Dcode'], $idRx)
$new = [regex]::Match($decSrc, $idRx)
if (-not $old.Success -or -not $new.Success) { throw 'Identity block ($identity = @''...''@) not found' }
$decSrc = $decSrc.Substring(0, $new.Groups[2].Index) + $old.Groups[2].Value + $decSrc.Substring($new.Groups[2].Index + $new.Groups[2].Length)

$parts = @(
    @{ m = $found['E']; b = (Pack $encSrc) },
    @{ m = $found['D']; b = (Pack $decSrc) }
) | Sort-Object { $_.m.Index } -Descending
foreach ($p in $parts) {
    $g = $p.m.Groups[2]
    $line = $p.m.Groups[1].Value + $p.b
    if ($line.Length -gt 8000) { throw "Encoded line is $($line.Length) chars; cmd.exe allows about 8190" }
    $text = $text.Substring(0, $g.Index) + $p.b + $text.Substring($g.Index + $g.Length)
}
$bak = $Target + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
Copy-Item -LiteralPath $Target -Destination $bak
[System.IO.File]::WriteAllText($Target, $text, $utf8)
Write-Host "Updated: $Target"
Write-Host "Backup:  $bak"
