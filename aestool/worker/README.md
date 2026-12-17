# AES Edit v17.3 — Cloudflare Worker

`worker.js` отдаёт страницу AES Edit как есть: тот же вид Edit, тот же формат шифровок.
Шифрование только в браузере (PBKDF2-SHA256 200 000 + AES-256-GCM). Worker ничего не хранит и пароль не видит.

## Развёртывание через панель Cloudflare
1. **Workers & Pages → Create → Create Worker** (шаблон «Hello World»), задай имя, например `aes-edit` → **Deploy**.
2. **Edit code**: удали всё содержимое, вставь целиком `worker.js` → **Deploy**.
3. Готово: `https://aes-edit.<твой-аккаунт>.workers.dev/`.
   Свой домен: **Settings → Domains & Routes → Add → Custom domain** (например `aes.example.com`)
   или маршрут `example.com/aes*`.

## Через wrangler (по желанию)
```
npx wrangler deploy worker.js --name aes-edit --compatibility-date 2026-10-01
```

## Обновление страницы
Новую версию HTML вставь в worker.js скриптом и задеплой заново:
```
python build_worker.py Cryptool_AES_Edit_vXX.html worker.js
```

## Что добавлено поверх HTML
- Заголовки безопасности: CSP запрещает странице загружать внешние скрипты и что-либо отправлять в сеть (`connect-src 'none'`), запрет встраивания во фрейм, `no-referrer`, `noindex`.
- `Cache-Control: no-store`: браузер всегда берёт актуальную версию.
- Разрешены только GET/HEAD; `robots.txt` запрещает индексацию.

Доступ к странице не ограничен: она не содержит секретов (пароль вводится при работе).
