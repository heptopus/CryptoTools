# CryptoTools

Набір моїх інструментів шифрування у стилі Microsoft Edit (синій консольний редактор).
Усе шифрування виконується локально: у браузері або в exe. Сервер ключів не бачить.

| Папка | Що це | Версія |
|---|---|---|
| `pgpedit/` | **pgpedit.exe**: консольний редактор (форк Microsoft Edit, Rust) з вшитим OpenPGP-ключем, шифрування файлів з командного рядка, блочне виділення | v17.4 |
| `pgpedit/pgpedit-demo.exe` | **Готова демо-збірка**: лише відкритий ключ, шифрує й перевіряє підписи, розшифрування й підпис недоступні | v17.4-demo |
| `pgptool/` | **PGP Edit**: HTML-редактор з OpenPGP (ключ у сторінці, пароль у blob під PIN) | v17.3 |
| `agetool/` | **AGE Edit**: HTML-редактор з шифруванням age (X25519) | v17.3 |
| `aestool/` | **AES Edit**: HTML-редактор, AES-256-GCM за паролем, без ключів; `worker/` — варіант для Cloudflare Worker | v17.3 |
| `cli/agecr/` | **agecr.cmd**: шифрування й розшифрування файлів age з командного рядка; приватний ключ вшивається утилітою `agecr-setkey.cmd` | v2.0 |
| `icons/` | **CryptoIcons.dll**: 16 іконок для панелі Total Commander | — |
| `docs/` | Опис формату gate-blob SB2 (Argon2id + XSalsa20-Poly1305) | — |

## Ключі та секрети

У репозиторії **немає ключів**. У `pgptool`, `agetool` і `pgpedit/crates/edit/pgpedit/config.js`
поля з ключами порожні (шаблон). Щоб отримати робочий інструмент:

1. **PGP Edit / AGE Edit**: відкрий сторінку з параметром `?setup`
   (`Cryptool_PGP_Edit_v17.3.html?setup`), згенеруй blob, встав свій ключ і blob у блок
   CONFIG і збережи файл **локально**, під іншим ім'ям, наприклад `*.local.html` (такі файли
   ігноруються git).
2. **pgpedit.exe**: встав той самий блок CONFIG з PGP Edit у
   `pgpedit/crates/edit/pgpedit/config.js` і збери exe (див. `pgpedit/BUILD_pgpedit.md`).
   Повний exe в репозиторій не кладеться: у ньому вшитий приватний ключ. Демо-версія
   `pgpedit/pgpedit-demo.exe` містить лише відкритий ключ, тому лежить у репозиторії.
3. **AES Edit** ключів не має, працює одразу.
4. **agecr.cmd**: у репозиторії без приватного ключа. Вшийте свій командою
   `agecr-setkey.cmd key.txt` або перенесіть зі старої копії: `agecr-setkey.cmd старий\agecr.cmd`
   (див. `cli/agecr/README.md`). Робочу копію з ключем у репозиторій не кладіть.

## Збірка pgpedit.exe (Windows)

Потрібні Visual Studio Build Tools (C++) і Rust (https://rustup.rs).
```
cd pgpedit
cargo build --release -p edit
copy target\release\edit.exe pgpedit.exe
```
Детально, разом зі збіркою з Linux: `pgpedit/BUILD_pgpedit.md`. Опис можливостей: `pgpedit/README.md`.

## Як завантажити

- Поточна версія: зелена кнопка **Code → Download ZIP**.
- Попередня версія: **Commits** → потрібний коміт → **Browse files** → **Code → Download ZIP**.

## Ліцензія

MIT © 2026 Yaroslav V. Mushkaiev. Сторонні бібліотеки зберігають свої ліцензії: перелік у `LICENSE`,
повні тексти й посилання на першоджерела — у `THIRD_PARTY_LICENSES.md`.
`pgpedit/` — форк Microsoft Edit (MIT, © Microsoft, `pgpedit/LICENSE`).
`cli/agecr/` працює з утилітою **age** від Filippo Valsorda (BSD-3-Clause, https://github.com/FiloSottile/age);
age.exe у репозиторій не входить, його завантажують окремо.
