# Gate blob SB2 (Cryptool PGP/AGE Edit v17.3+, pgpedit.exe v17.3, Secure Edit 2.0+)

С версии v17.3 PIN-gate в HTML-редакторах не использует `crypto.subtle` и поэтому работает и по `http://`. Старый формат (PBKDF2-SHA256 + AES-GCM, соль = отпечаток ключа или AGE_PUBLIC_KEYS[0]) в HTML больше не читается: страница показывает «Старий формат blob… згенеруйте новий через ?setup». pgpedit.exe читает оба формата.

## Формат
```
"SB2:" + base64( flags(1) | opslimit u32 LE | memlimit u32 LE (байты) | salt(16) | nonce(24) | secretbox(JSON) )
```
- flags bit0 = PIN установлен (если 0, blob открывается пустым PIN без диалога).
- key = `crypto_pwhash(32, PIN, salt, opslimit, memlimit, ALG_ARGON2ID13)` (libsodium). В Rust то же самое: `argon2` crate, Argon2id v0x13, p=1, m = memlimit/1024 КиБ.
- `secretbox` = `crypto_secretbox_easy` (XSalsa20-Poly1305; MAC 16 байт, затем шифротекст), nonce 24 байта. В Rust: `xsalsa20poly1305` crate.
- base64 — стандартный (с `+/` и `=`), пробелы/переводы строк при чтении игнорировать.
- Текущие параметры: opslimit = 4, memlimit = 256 МБ (≈1,5–2 с на попытку PIN в браузере, ≈1,5 с в pgpedit). Облегчённый пресет Secure Edit: 3 / 64 МБ.

## JSON внутри blob
- AGE — `{"k": "...", "p": "...", "gate": "..."}`.
- PGP, вариант A (совместимый, v17.3 / pgpedit): `{"passphrase": "..."}` — сам ключ лежит отдельно (`PRIVATE_KEY` в CONFIG / `pgp_private_key` в Secure Edit), зашифрованный этой пасфразой.
- **PGP, вариант B («ключ внутри blob», Secure Edit 2.0+): `{"k": "<armored PRIVATE KEY BLOCK>"}`** — приватный ключ целиком внутри blob, обычно **уже расшифрованный** (без S2K-пасфразы). Тогда `PRIVATE_KEY` отдельно не нужен (пустой), публичный ключ хранится отдельно (`pgp_public_key`), чтобы шифровать без PIN.
  - Допустимо и `{"k": "<зашифрованный ключ>", "passphrase": "..."}`.
  - Смысл: при краже конфига ключ можно атаковать только через PIN → Argon2id; в варианте A слабую пасфразу ключа можно перебирать через быстрый S2K OpenPGP в обход Argon2. При случайной пасфразе ≥128 бит варианты равноценны.

### Правило чтения (оба варианта, эталон — Secure Edit app.js `keyFromSecrets`)
```js
const json = sb2Open(blob, pin);                 // throws BadPin / «Криптографія недоступна»
const armored = json.k || PRIVATE_KEY;            // ключ из blob имеет приоритет
if (!armored) throw new Error("Немає приватного ключа ні в blob, ні в PRIVATE_KEY");
let key = await openpgp.readPrivateKey({ armoredKey: armored });
if (!key.isDecrypted()) {
    if (json.passphrase === undefined) { /* спросить пасфразу вручну */ }
    key = await openpgp.decryptKey({ privateKey: key, passphrase: json.passphrase });
}
// публичный: PUBLIC_KEY из конфига, иначе key.toPublic()
```

### Создание варианта B (эталон — Secure Edit «Крипто → Налаштування ключа»)
```js
let priv = await openpgp.readPrivateKey({ armoredKey: userArmored });
if (!priv.isDecrypted()) priv = await openpgp.decryptKey({ privateKey: priv, passphrase: userPassphrase });
const blob = sb2Seal({ k: priv.armor() }, pin, 4, 256 * 1048576);   // flags bit0 = pin ? 1 : 0
const back = sb2Open(blob, pin);   // контрольная проверка
// в конфиг: PUBLIC_KEY = priv.toPublic().armor(), PRIVATE_KEY = "", blob
```
Резервная копия (обязательно предлагать): `openpgp.encryptKey({ privateKey: priv, passphrase: pin }).armor()` → `.asc`.

## Ошибки (раздельные)
- «Невірний PIN» — не прошла проверка secretbox.
- «Криптографія недоступна: …» — libsodium не загрузился или Argon2 не выполнился.
- «Старий формат blob…» / «Пошкоджений blob…» — проблема с blob.
- «Немає приватного ключа…» — ни `k` в blob, ни отдельного ключа.

## Совместимость (на 19.10.2026)
| | вариант A `{"passphrase"}` | вариант B `{"k"}` |
|---|---|---|
| Secure Edit 2.0+ | ✅ | ✅ |
| Cryptool PGP Edit HTML v17.3 | ✅ | ❌ (нужна доработка по правилу чтения выше) |
| pgpedit.exe v17.3 | ✅ | ❌ (нужна доработка: если в JSON есть `k` — брать ключ из него; PRIVATE_KEY может быть пустым) |

## Прочее в v17.3
- PGP: OpenPGP.js работает без `crypto.subtle` (проверено на RSA-4096: шифрование, расшифровка, подпись, проверка).
- AGE: во встроенной библиотеке age при отсутствии `crypto.subtle` принудительно используется X25519 на чистом JS (@noble).
- AES: формат сообщений прежний (PBKDF2 200k + AES-256-GCM). WebCrypto, если доступен, иначе @noble (чистый JS).
- Встроено: libsodium-wrappers-sumo 0.7.15 (PGP, AGE), @noble/ciphers 1.3.0 + @noble/hashes 1.8.0 (AES).

## pgpedit.exe v17.3
- CONFIG взят из рабочего Cryptool_PGP_Edit_v17.3.html (ключ перешифрован под новую пасфразу, отпечаток прежний 5DAF A58A … FFCC B82B, blob SB2 с PIN).
- Совместимость проверена: blob, созданный в HTML `?setup`, открывается в pgpedit (с PIN и без PIN).
- Пересборка: `BUILD_pgpedit.md` в архиве исходников. Ключи лежат в `crates/edit/pgpedit/config.js`, версия — в `gpg.rs` (VERSION) и `build/main.rs` (ProductVersion).
