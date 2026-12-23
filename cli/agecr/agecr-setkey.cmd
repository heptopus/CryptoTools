@echo off
chcp 65001 >nul
setlocal disabledelayedexpansion
:: ╔══════════════════════════════════════════════════════════════╗
:: ║  agecr-setkey.cmd — вшиває приватний ключ age в agecr.cmd    ║
:: ╚══════════════════════════════════════════════════════════════╝
::
::   agecr-setkey.cmd key.txt               ключ з файлу (AGE-SECRET-KEY-1...)
::   agecr-setkey.cmd key.age               ключ, уже зашифрований паролем (age -p -a)
::   agecr-setkey.cmd old\agecr.cmd         перенести ключ зі старої копії agecr.cmd
::   agecr-setkey.cmd -new                  згенерувати новий ключ (на диск не пишеться)
::   agecr-setkey.cmd key.txt D:\x\agecr.cmd   інший файл agecr.cmd (за замовчуванням поруч)
::
:: Файл ключа можна просто перетягнути мишею на agecr-setkey.cmd.
:: Ключ шифрується вашим паролем (age -p -a) і ховається в base64-рядку
:: -EncodedCommand усередині agecr.cmd. Перед зміною робиться копія agecr.cmd.bak-ДАТА.
:: Код після рядка-мітки PS-START виконує PowerShell; cmd до нього не доходить.

set "PATH=%~dp0;%PATH%"
set "SK_SELF=%~f0"
set "SK_KEY=%~1"
set "SK_TARGET=%~2"
if not defined SK_TARGET set "SK_TARGET=%~dp0agecr.cmd"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText($env:SK_SELF,[Text.Encoding]::UTF8); $m=[regex]::Match($s,'(?m)^#PS-START\r?$'); if(-not $m.Success){exit 9}; iex $s.Substring($m.Index)"
set "SK_RC=%errorlevel%"
echo.
pause
exit /b %SK_RC%

#PS-START
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = New-Object System.Text.UTF8Encoding $false
# Windows PowerShell 5.1: після chcp 65001 [Console]::InputEncoding = UTF-8 з BOM, і .NET
# дописує BOM на початок stdin кожної програми, яку ми запускаємо з pipe (age його не приймає).
try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
$utf8 = New-Object System.Text.UTF8Encoding $false
$lineRx = '(?m)^([ \t]*powershell(?:\.exe)?\b[^\r\n]*?-EncodedCommand[ \t]+)([A-Za-z0-9+/=]+)([ \t]*)(?=\r?$)'
$idRx   = "(?s)(\`$identity = @'\r?\n)(.*?)(\r?\n'@)"
$armRx  = '(?s)-----BEGIN AGE ENCRYPTED FILE-----.*?-----END AGE ENCRYPTED FILE-----'

function Say([string]$m, [string]$c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Fail([string]$m) { Say $m 'Red'; exit 1 }
function Unpack([string]$b) { [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b)) }
function Pack([string]$s) { [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($s)) }
function Ask([string]$q) { $a = Read-Host $q; return ($a -match '^(y|yes|т|так|д|да)$') }
function Clean-Armor([string]$a) {
    # Нормалізує armor: тільки LF, без пробілів на краях рядків.
    (($a -replace "`r", '') -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join "`n"
}

foreach ($t in 'age', 'age-keygen') {
    if (-not (Get-Command $t -ErrorAction SilentlyContinue)) { Fail "Не знайдено $t.exe. Покладіть age.exe і age-keygen.exe поруч з agecr-setkey.cmd або в теку з PATH." }
}

# ---- 1. Файл agecr.cmd, у який вшиваємо ключ -------------------------------
$target = [System.IO.Path]::GetFullPath($env:SK_TARGET)
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { Fail "Не знайдено файл: $target" }
$text = [System.IO.File]::ReadAllText($target, [System.Text.Encoding]::UTF8)
$dec = $null
foreach ($m in [regex]::Matches($text, $lineRx)) {
    $code = Unpack $m.Groups[2].Value
    if ($code -match '#AGECR-DECRYPT') {
        if ($dec) { Fail "У $target два рядки розшифрування; очікувався один." }
        $dec = @{ m = $m; code = $code }
    }
}
if (-not $dec) { Fail "У $target не знайдено рядок розшифрування з міткою #AGECR-DECRYPT. Це точно agecr.cmd з CryptoTools?" }
if (-not [regex]::IsMatch($dec.code, $idRx)) { Fail "У рядку розшифрування не знайдено блок `$identity = @'...'@." }

# ---- 2. Звідки взяти ключ ---------------------------------------------------
$src = $env:SK_KEY
if (-not $src) {
    Say ''
    Say 'Вкажіть файл ключа (key.txt, key.age або стару копію agecr.cmd)' 'Cyan'
    Say 'або введіть -new, щоб згенерувати новий ключ.' 'Cyan'
    $src = (Read-Host 'Файл або -new').Trim().Trim('"')
    if (-not $src) { Fail 'Нічого не вказано.' }
}

$armor = $null      # ключ, зашифрований паролем (ASCII armor)
$plain = $null      # відкритий текст ключа (тільки в пам'яті)
$isNew = $false

if ($src -eq '-new') {
    $isNew = $true
    $plain = @(& age-keygen)
    if ($LASTEXITCODE -ne 0 -or -not ($plain -match '^AGE-SECRET-KEY-1')) { Fail 'age-keygen не зміг створити ключ.' }
    Say 'Новий ключ згенеровано в пам''яті.' 'Green'
} else {
    $path = [System.IO.Path]::GetFullPath($src)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail "Не знайдено файл: $path" }
    if ($path -eq $target) { Fail 'Файл ключа і цільовий agecr.cmd — це один і той самий файл.' }
    $raw = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
    if ($raw -match $armRx) {
        $armor = Clean-Armor $Matches[0]
        Say 'Знайдено ключ, уже зашифрований паролем.' 'Green'
    } elseif ($raw -match '(?m)^AGE-SECRET-KEY-1') {
        $plain = @(($raw -replace "`r", '') -split "`n" | Where-Object { $_ -match '^(#|AGE-SECRET-KEY-1)' })
        Say 'Знайдено відкритий приватний ключ.' 'Green'
    } elseif ($raw -match '-EncodedCommand') {
        # Стара копія agecr.cmd: шукаємо armor у декодованих рядках PowerShell.
        foreach ($m in [regex]::Matches($raw, $lineRx)) {
            $c = Unpack $m.Groups[2].Value
            $c = $c -replace '`n', "`n"          # старий формат: "...`n..." в одному рядку
            $hit = [regex]::Match($c, $armRx)
            if ($hit.Success) { $armor = Clean-Armor $hit.Value; break }
        }
        if (-not $armor) { Fail "У $path не знайдено вшитого ключа (BEGIN AGE ENCRYPTED FILE)." }
        Say 'Знайдено вшитий ключ у старій копії agecr.cmd.' 'Green'
    } elseif ($raw.StartsWith('age-encryption.org/v1')) {
        Fail 'Це бінарний .age файл. Зашифруйте ключ з -a (age -p -a -o key.age key.txt) або дайте key.txt.'
    } else {
        Fail "У $path немає ні AGE-SECRET-KEY-1..., ні BEGIN AGE ENCRYPTED FILE."
    }
}

# ---- 3. Відкритий ключ і шифрування паролем ---------------------------------
if ($armor) {
    Say ''
    Say 'Перевірка: введіть пароль цього ключа.' 'Cyan'
    $plain = @($armor | age -d)
    if ($LASTEXITCODE -ne 0 -or -not ($plain -match '^AGE-SECRET-KEY-1')) { Fail 'Неправильний пароль або пошкоджений ключ. agecr.cmd не змінено.' }
} else {
    Say ''
    Say 'Придумайте пароль для ключа і введіть його двічі.' 'Cyan'
    Say 'Не залишайте порожнім: тоді age сам придумає пароль і покаже його один раз.' 'DarkYellow'
    $out = @($plain | age -e -p -a)
    if ($LASTEXITCODE -ne 0) { Fail 'age не зміг зашифрувати ключ. agecr.cmd не змінено.' }
    $armor = Clean-Armor ($out -join "`n")
    if ($armor -notmatch $armRx) { Fail 'Неочікуваний результат age -p -a. agecr.cmd не змінено.' }
}
$pub = @($plain | age-keygen -y)
$plain = $null
if ($LASTEXITCODE -ne 0 -or -not ($pub -match '^age1')) { Fail 'Не вдалося отримати відкритий ключ. agecr.cmd не змінено.' }
$pub = @($pub | Where-Object { $_ -match '^age1' })

# ---- 4. Вписуємо ключ у рядок -EncodedCommand ------------------------------
$code = $dec.code
$im = [regex]::Match($code, $idRx)
$code = $code.Substring(0, $im.Groups[2].Index) + $armor + $code.Substring($im.Groups[2].Index + $im.Groups[2].Length)
$b64 = Pack $code
$g = $dec.m.Groups[2]
$newLine = $dec.m.Groups[1].Value + $b64
if ($newLine.Length -gt 8000) { Fail "Рядок вийшов $($newLine.Length) символів, cmd.exe приймає до ~8190. agecr.cmd не змінено." }
$text = $text.Substring(0, $g.Index) + $b64 + $text.Substring($g.Index + $g.Length)

# ---- 5. Відкритий ключ у RECIPIENTS -----------------------------------------
Say ''
foreach ($p in $pub) { Say "Відкритий ключ: $p" 'Yellow' }
$nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
foreach ($p in $pub) {
    if ($text.Contains($p)) { Say 'Він уже є в RECIPIENTS.' 'Green'; continue }
    if (Ask 'Додати його в RECIPIENTS, щоб нові файли можна було розшифрувати цим ключем? (y/n)') {
        $rm = [regex]::Matches($text, '(?m)^[ \t]*set "RECIPIENTS=[^\r\n]*')
        if ($rm.Count -gt 0) {
            $last = $rm[$rm.Count - 1]
            $ins = $nl + 'set "RECIPIENTS=!RECIPIENTS!|' + $p + '"'
            $text = $text.Insert($last.Index + $last.Length, $ins)
        } else {
            $am = [regex]::Match($text, '(?m)^[ \t]*set "ARMOR=')
            if (-not $am.Success) { Say 'Не знайшов місця для RECIPIENTS, додайте рядок вручну.' 'Red'; continue }
            $text = $text.Insert($am.Index, 'set "RECIPIENTS=' + $p + '"' + $nl + $nl)
        }
        Say 'Додано.' 'Green'
    }
}

# ---- 6. Запис ---------------------------------------------------------------
$bak = $target + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
Copy-Item -LiteralPath $target -Destination $bak
[System.IO.File]::WriteAllText($target, $text, $utf8)

# Контроль: перечитати і переконатися, що вшито саме цей ключ.
$chk = [System.IO.File]::ReadAllText($target, [System.Text.Encoding]::UTF8)
$okChk = $false
foreach ($m in [regex]::Matches($chk, $lineRx)) {
    $c = Unpack $m.Groups[2].Value
    if ($c -match '#AGECR-DECRYPT' -and $c.Contains($armor)) { $okChk = $true }
}
if (-not $okChk) {
    Copy-Item -LiteralPath $bak -Destination $target -Force
    Fail 'Перевірка після запису не пройшла, agecr.cmd відновлено з копії.'
}
Say ''
Say "Готово: ключ вшито в $target" 'Green'
Say "Резервна копія: $bak" 'Gray'
Say '(у копії лежить попередній ключ; видаліть її, коли переконаєтеся, що все працює)' 'Gray'
if ($isNew) {
    Say ''
    Say 'Увага: новий приватний ключ існує тільки всередині agecr.cmd (зашифрований вашим паролем).' 'DarkYellow'
    Say 'Збережіть копію agecr.cmd у надійному місці й не забудьте пароль, інакше файли не розшифрувати.' 'DarkYellow'
}
exit 0
