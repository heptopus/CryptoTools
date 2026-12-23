#AGECR-ENCRYPT
# Шифрування файлів. Список файлів, ключі й режим приходять зі змінних
# середовища, які заповнює agecr.cmd: FILELIST, RECIPIENTS, ARMOR.
# Після змін запустіть build.ps1, щоб оновити рядок -EncodedCommand.
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = New-Object System.Text.UTF8Encoding $false
# Windows PowerShell 5.1: після chcp 65001 [Console]::InputEncoding = UTF-8 з BOM, і .NET
# дописує BOM на початок stdin кожної програми, яку ми запускаємо з pipe (age його не приймає).
try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
$files = $env:FILELIST -split '\|' | Where-Object { $_ }
$armor = $env:ARMOR -eq 'yes'
$keys  = $env:RECIPIENTS -split '\|' | Where-Object { $_ }
if (-not $keys) {
    Write-Host 'No recipients: set RECIPIENTS at the top of agecr.cmd' -ForegroundColor Red
    Read-Host 'Press Enter'
    exit 1
}
$ra = $keys | ForEach-Object { '-r', $_ }
$ok = 0; $fail = 0
foreach ($f in $files) {
    Write-Host ('Encrypting: ' + $f) -ForegroundColor Cyan
    if ($armor) { age @ra --armor -o ($f + '.age') $f }
    else        { age @ra         -o ($f + '.age') $f }
    if ($LASTEXITCODE -eq 0) { Write-Host ('Done: ' + $f + '.age') -ForegroundColor Green; $ok++ }
    else                     { Write-Host ('Error: ' + $f) -ForegroundColor Red; $fail++ }
}
Write-Host ''
$mode = if ($armor) { ' [armor]' } else { '' }
Write-Host ('Result' + $mode + ': ' + $ok + ' OK, ' + $fail + ' failed') -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Yellow' })
if ($fail -gt 0) {
    Read-Host 'Press Enter'
} else {
    for ($i = 5; $i -ge 1; $i--) {
        Write-Host ("`rClosing in $i sec...") -NoNewline
        Start-Sleep 1
    }
}
