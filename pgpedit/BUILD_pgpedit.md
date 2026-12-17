# Как самому пересобрать pgpedit.exe (v17.4)

## 1. Что и где менять

| Что | Файл | Что именно |
|---|---|---|
| **Ключи и blob** (главное) | `crates/edit/pgpedit/config.js` | Заменить весь блок целиком: `EXTRA_PUBLIC_KEYS`, `PRIVATE_KEY`, `ENCRYPTED_PASSPHRASE_BASE64` |
| Версия программы | `crates/edit/src/bin/edit/gpg.rs` | строка `pub const VERSION: &str = "v17.4";` |
| Версия в свойствах exe (Windows) | `crates/edit/build/main.rs` | `.set("ProductVersion", "17.4")` |
| то же, для сборки из Linux | `crates/edit/pgpedit/res/pgpedit.rc` | `FILEVERSION 17,4,0,0`, `PRODUCTVERSION 17,4,0,0`, строки `"17.4"` |
| Иконка exe | `crates/edit/pgpedit/res/pgpedit.ico` | заменить файл (имя оставить) |

### Как заменить ключи

1. Открой рабочий `Cryptool_PGP_Edit_vXX.html` в текстовом редакторе.
2. Скопируй всё от строки `/* ===== ADDITIONAL PUBLIC KEYS ===== */` до строки `const ENCRYPTED_PASSPHRASE_BASE64 = \`...\`;` включительно.
3. Вставь вместо всего содержимого `crates/edit/pgpedit/config.js`. Комментарии сверху можно оставить.

Программа сама находит в этом файле три константы по именам, поэтому формат должен быть тот же, что в HTML: значения в обратных кавычках `` ` ``.

pgpedit понимает оба формата blob:
- `SB2:…` — HTML v17.3 и новее (Argon2id + XSalsa20-Poly1305, libsodium);
- старый base64 без префикса — HTML v17.2 и раньше (PBKDF2 + AES-GCM).

Отпечаток ключа и состояние gate после сборки проверяются командой `pgpedit -i`.

## 2. Сборка на Windows (проще всего)

Нужно один раз:
1. **Visual Studio Build Tools** (бесплатно): компонент «Разработка классических приложений на C++» (MSVC + Windows SDK).
2. **Rust**: https://rustup.rs → `rustup-init.exe`, всё по умолчанию.

Сборка (cmd или PowerShell в корне распакованного `pgpedit-src`):
```
cargo build --release -p edit
copy target\release\edit.exe pgpedit.exe
```
Иконка, версия и манифест (UTF-8, длинные пути) подтянутся сами из `crates/edit/build/main.rs`. Первая сборка занимает несколько минут, повторные быстрее.

Проверка:
```
pgpedit -v
pgpedit -i
pgpedit -e test.txt
pgpedit -d test.txt.asc -o check.txt
```

> Если Rust ругается на версию: нужен Rust 1.93 или новее (`rustup update`).

## 3. Сборка из Linux (как собираю я) — по желанию

Нужны Rust, `pip install ziglang`, `cargo install cargo-zigbuild`, исходники Rust std (`rustup component add rust-src`).
```
cd crates/edit/pgpedit/res && python3 -m ziglang rc /fo pgpedit.res pgpedit.rc && cd -
RUSTC_BOOTSTRAP=1 RUSTFLAGS="-C link-arg=$PWD/crates/edit/pgpedit/res/pgpedit.res" \
  cargo zigbuild --release --target x86_64-pc-windows-gnu -Zbuild-std=std,panic_abort
cp target/x86_64-pc-windows-gnu/release/edit.exe pgpedit.exe
```

## 3a. Демо-версия pgpedit-demo.exe

Демо собирается из `crates/edit/pgpedit/config.demo.js`, где лежит только **открытый** ключ (`PUBLIC_KEY`), с флагом `--features demo`.
Демо умеет шифровать и проверять подписи. При расшифровке и подписи показывает сообщение, что это демо и закрытого ключа нет.

Windows:
```
cargo build --release -p edit --features demo
copy target\release\edit.exe pgpedit-demo.exe
```
Linux (ресурсы демо — `pgpedit-demo.rc`):
```
cd crates/edit/pgpedit/res && python3 -m ziglang rc /fo pgpedit-demo.res pgpedit-demo.rc && cd -
RUSTC_BOOTSTRAP=1 RUSTFLAGS="-C link-arg=$PWD/crates/edit/pgpedit/res/pgpedit-demo.res" \
  cargo zigbuild --release -p edit --features demo --target x86_64-pc-windows-gnu -Zbuild-std=std,panic_abort
cp target/x86_64-pc-windows-gnu/release/edit.exe pgpedit-demo.exe
```
Чтобы сменить ключ демо, вставь свой PUBLIC KEY BLOCK в `PUBLIC_KEY` в `config.demo.js`.

## 4. Что не трогать

- Код gate (`crates/edit/src/bin/edit/gpg.rs`): параметры Argon2 читаются из самого blob, менять код при смене PIN или blob не нужно.
- Остальной код Microsoft Edit.

## 5. Безопасность

`config.js` и собранный exe содержат приватный ключ (защищён пасфразой, пасфраза — в blob под PIN). Не выкладывай их публично и не коммить в открытые репозитории.
