# Вариант 2 (гарантированный): свой VLESS + REALITY на VPS

Если провайдер режет rutracker по IP (локальный DPI-обход не спасает) — это вариант,
который работает всегда: свой сервер за границей, TLS-туннель, неотличимый от
обычного HTTPS к `www.microsoft.com` (REALITY-маскировка, детектится только как
«человек ходит на microsoft.com»).

## 1. VPS

Арендуй VPS **вне РФ** (любой: Hetzner/Contabo/Vultr/AEZA и т.п.), Ubuntu 22/24,
открытый порт 443.

## 2. Сервер

```bash
mkdir -p /opt/xray && cd /opt/xray
# положи сюда server/config.json и server/docker-compose.yml

# сгенерируй ключи/UUID/shortid:
docker run --rm teddysun/xray xray x25519          # → Private key / Public key
cat /proc/sys/kernel/random/uuid                   # → UUID
openssl rand -hex 8                                # → shortId
```

Подставь в `config.json` (сервер):
- `{{UUID}}` → UUID
- `{{PRIVATE_KEY}}` → Private key из x25519
- `{{SHORT_ID}}` → shortId

```bash
docker compose up -d
```

Проверка маскировки (должен отдаваться настоящий сайт microsoft):
```bash
curl -sk https://127.0.0.1 -I
```

## 3. Клиент на Windows

В `client/config.json` подставь: `VPS_IP`, `{{UUID}}`, `{{PUBLIC_KEY}}` (Public key
с сервера!), `{{SHORT_ID}}`.

Дальше один из путей:

**а) v2rayN / Nekoray (GUI)** — просто вставь share-ссылку (подставив свои значения):

```
vless://{{UUID}}@VPS_IP:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk={{PUBLIC_KEY}}&sid={{SHORT_ID}}&type=tcp&flow=xtls-rprx-vision#rutracker-vps
```

v2rayN: «Серверы → Импорт из буфера обмена». Роутинг: включи правило «только
заданные домены через прокси» или добавь домены `rutracker.org`, `rutracker.net`,
`rutracker.cc`, `rutracker.cr` в правило proxy.

**б) Чистый xray-core** — положи готовый `client/config.json` рядом с `xray.exe`
и запусти `xray run -c config.json`. Получишь:
- SOCKS5 `127.0.0.1:10808`
- HTTP `127.0.0.1:10809`

Пропиши прокси в браузере (или расширении типа SwitchyOmega) на `127.0.0.1:10809`.
В конфиге уже прописано правило: rutracker → через прокси, всё остальное → напрямую.

## Почему это не палится

- REALITY: при пробе «без ключей» отдаётся настоящий сертификат `www.microsoft.com`
  — фильтр видит валидный TLS к майкрософту.
- Отпечаток клиента (`fingerprint: chrome`) — uTLS под uTLS-профиль Chrome.
- Никаких VPN-протоколов (WireGuard/OpenVPN) — только TCP/443 TLS 1.3.
