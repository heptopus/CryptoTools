#AGECR-DECRYPT
# Розшифрування файлів. Приватний ключ вшитий нижче, зашифрований паролем
# (age -p -a). Його вписує agecr-setkey.cmd; руками блок не редагувати.
# Розшифрований ключ живе тільки в пам'яті й передається в age через
# стандартний вхід (-i -), на диск не пишеться. Потрібен age 1.1.0 або новіший.
# Після змін запустіть build.ps1, щоб оновити рядок -EncodedCommand.
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = New-Object System.Text.UTF8Encoding $false
# Windows PowerShell 5.1: після chcp 65001 [Console]::InputEncoding = UTF-8 з BOM, і .NET
# дописує BOM на початок stdin кожної програми, яку ми запускаємо з pipe (age його не приймає).
try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
#AGECR-IDENTITY
$identity = @'
NO-KEY: run agecr-setkey.cmd
'@
if ($identity -notmatch 'BEGIN AGE ENCRYPTED FILE') {
    Write-Host 'No private key is embedded yet. Run agecr-setkey.cmd (see README.md).' -ForegroundColor Red
    Read-Host 'Press Enter'
    exit 1
}
Write-Host 'Enter passphrase for identity:' -ForegroundColor Cyan
$plainKey = @($identity | age -d)
$ec = $LASTEXITCODE
if ($ec -ne 0 -or -not ($plainKey -match '^AGE-SECRET-KEY-')) {
    $plainKey = $null
    Write-Host 'Wrong passphrase or error' -ForegroundColor Red
    Read-Host 'Press Enter'
    exit 1
}
$files = $env:FILELIST -split '\|' | Where-Object { $_ }
$ok = 0; $fail = 0
foreach ($in in $files) {
    $out = if ($in -match '\.age$') { $in -replace '\.age$', '' } else { $in + '.dec' }
    Write-Host ('Decrypting: ' + $in)
    $plainKey | age -d -i - -o $out $in
    if ($LASTEXITCODE -eq 0) { Write-Host ('Done: ' + $out) -ForegroundColor Green; $ok++ }
    else                     { Write-Host ('Error: ' + $in) -ForegroundColor Red; $fail++ }
}
$plainKey = $null
[System.GC]::Collect()
Write-Host ''
Write-Host ('Result: ' + $ok + ' OK, ' + $fail + ' failed') -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Yellow' })
if ($fail -gt 0) {
    Read-Host 'Press Enter'
} else {
    for ($i = 5; $i -ge 1; $i--) {
        Write-Host ("`rClosing in $i sec...") -NoNewline
        Start-Sleep 1
    }
}
