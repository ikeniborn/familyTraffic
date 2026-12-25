# familyTraffic VPN — Руководство

## Select services on a fresh host

1. Select **VPN only**, **Proxy only**, or **VPN and proxy** in the installer.
2. Accept the displayed ports or enter free TCP ports. The HTTPS default is 443 on a proxy-only host and 8118 on a combined host.
3. Enable SOCKS5 over TLS if required. Its default port is 1080. Enable plaintext listeners only on an appropriate network.
4. For a TLS proxy, supply the server domain and certificate contact email. For VPN, select the Reality destination.
5. Enter a trusted source IP or CIDR to grant access to all inbound host ports and protocols. Leave it empty to allow TCP 22 from any address.
6. Review the service and port summary. Add a user with the installed management CLI. A fresh proxy refuses forwarding until it has an authorized user.

The optional connection type for user creation is `vpn`, `proxy`, or `both`. Generated HTTPS proxy links include the selected port, including `:443` on a default proxy-only installation.

## IPv4 client connections

Use a server with a public IPv4 address. For the public proxy, point an A record to that address.
Use a dedicated DNS name without AAAA records, including records reached through aliases.
The installer checks the name during setup and before certificate acquisition.
If the DNS query fails, restore DNS access and retry. Keep the name IPv4-only after setup.
Clients can select IPv6 if someone later adds an AAAA record.

VLESS Reality and numeric proxy links use a valid saved `SERVER_IP`.
If the value is missing, malformed or IPv6, the CLI tries IPv4 HTTPS lookups.
If detection fails, check the server address before issuing client profiles.
For servers behind NAT, check that the detected address accepts incoming connections.
TLS proxy links retain the domain for certificate validation. Local proxy links use `127.0.0.1`.

MTProxy advertises the public IPv4 in Telegram links. Setup binds mtg to that address when it belongs to the host.
Behind NAT, it selects the single IPv4 address on the default interface. Forward the public TCP port to this address.
If the choice is ambiguous, setup stops. Check the addresses and default route before retrying.
The internal nginx listener on TCP 4443 uses `127.0.0.1`. Keep that port closed externally.

On an active UFW firewall, setup adds an IPv4-only rule for MTProxy when needed.
Existing IPv6 rules stay in place. Review custom restrictions before setup.
An IPv6-only grant cannot satisfy IPv4 verification for an authenticated proxy.
The proxy Fail2ban jail covers HTTP and SOCKS authentication failures. It does not cover MTProxy or VLESS.
Keep IPv6 protection for other services. This policy preserves outgoing Xray traffic, host IPv6 and DNS provider addresses.

## Copy a fixed IPv4 link for outbound-proxy

Use an outbound-proxy build that supports the fixed IPv4 and SNI format introduced in v0.14.0.
Interactive user creation, credential display and password reset keep the usual HTTPS link.
When the server resolves one suitable IPv4 address, the CLI also shows a link like this example.

```text
https://alice:example-password@192.0.2.10:443?sni=proxy.example.com
```

The client connects to the address and verifies the certificate against the original domain.
Behind NAT, point the domain's A record at the inbound address. Forward the displayed TCP port without changing it.
The CLI ignores the outbound address in `SERVER_IP` for this link. DNS alone cannot confirm port forwarding.
Check the address from the client network. After a DNS change, copy a fresh link with `familytraffic show-user`.

If DNS fails or returns multiple addresses, use the usual link.
The CLI skips private, loopback, link-local and carrier NAT addresses, numeric hosts and plaintext proxies.
The single-line `http_config.txt` and application exports stay unchanged.
With `--proxy-password-stdin`, creation prints neither credential link. Keep both links private.

## Open the public website

On a proxy-only installation with default ports, open `https://<domain>/`. In combined mode, the same page is available at `https://<domain>/` and `https://<domain>:8118/`. For custom ports, append the selected public port to the domain. HTTPS clients use 443 when the port is omitted.

A direct GET or HEAD of the root opens the static page without a login, including before the first account is created. Unknown page paths return 404. Proxy forwarding still requires valid proxy credentials. VPN clients keep their existing links.

For an existing TLS deployment, install the management scripts and libraries from the same release as the application image. Run the security reconciliation with the local immutable image ID. It validates the domain, certificates, runtime settings and browser responses. In combined mode the service domain must be distinct from every enabled Tier 2 hostname and Reality server name. If reconciliation reports a conflict, keep the existing client names and select a separate service domain with its certificate before retrying.

```bash
sudo familytraffic-security reconcile --image "$IMAGE_ID"
```

**v5.33** · [← README](../README.md)

---

## Содержание

1. [Предварительные требования](#1-предварительные-требования)
2. [Установка](#2-установка)
3. [Управление пользователями](#3-управление-пользователями)
4. [Подключение клиентов](#4-подключение-клиентов)
5. [SOCKS5 и HTTP прокси](#5-socks5-и-http-прокси)
6. [Tier 2 транспорты (WS / XHTTP / gRPC)](#6-tier-2-транспорты-ws--xhttp--grpc)
7. [Reverse proxy](#7-reverse-proxy)
8. [External proxy](#8-external-proxy)
9. [Обновление сертификатов](#9-обновление-сертификатов)
10. [Диагностика](#10-диагностика)
11. [Удаление](#11-удаление)
12. [Обновление версии](#12-обновление-версии)

---

## 1. Предварительные требования

**Сервер:**
- Ubuntu 20.04+ или Debian 10+
- Публичный IPv4-адрес
- Inbound TCP access to the selected public ports. TLS proxy installations also require TCP 80 for the HTTP-01 challenge.

**Для TLS-прокси, Tier 2, Reverse proxy:**
- Домен с A-записью, указывающей на IP сервера
- Email для Let's Encrypt

**Зависимости** (устанавливает `install.sh`):
- Docker 24+, Docker Compose v2
- certbot
- ufw, jq, qrencode

---

## 2. Установка

```bash
git clone <repo-url>
cd vless
sudo ./install.sh
```

Choose the services and ports using the table at the start of this guide. The installer checks for port conflicts before applying the selection. VPN modes ask for a Reality destination. TLS proxy modes ask for the domain and certificate contact email.

Create users after installation. Choose a connection type supported by the installed services. A proxy begins serving traffic when the first proxy-enabled user is provisioned. [SSH, UFW and deferred proxy setup](INSTALLER_RECOVERY.md).

**Файлы устанавливаются в `/opt/familytraffic/`:**

```
/opt/familytraffic/
├── config/
│   ├── xray_config.json         # Конфигурация Xray
│   ├── nginx/nginx.conf         # Конфигурация nginx (stream + http, внутри familytraffic)
│   ├── reverse-proxy/           # Legacy: конфиги reverse proxy (удалён в v5.33)
│   └── keys/                    # Reality ключи (private.key, public.key)
├── data/
│   ├── users.json               # База пользователей
│   ├── transports.json          # Tier 2 транспорты
│   └── clients/<name>/          # Конфигурации клиентов (URI, QR, proxy-файлы)
└── logs/
    ├── xray/
    └── nginx/
```

**Контейнеры Docker:**

| Контейнер | Назначение | Всегда |
|---|---|---|
| `familytraffic` | Единый контейнер: nginx (SNI routing 443, TLS termination 1080/8118, Tier 2 8448) + xray + certbot-cron + supervisord | ✅ |
| `familytraffic-mtproxy` | Telegram MTProxy (опциональный, отдельный контейнер) | Опционально |

**CLI-инструменты** после установки:
```
/usr/local/bin/familytraffic
/usr/local/bin/familytraffic-external-proxy
/usr/local/bin/familytraffic-cert-renew
```

---

## 3. Управление пользователями

### Добавить пользователя

```bash
sudo familytraffic add-user <name>
```

Команда:
- Генерирует UUID и fingerprint
- Добавляет пользователя в `xray_config.json` с `flow: xtls-rprx-vision`
- Выводит VLESS URI и QR код
- Создаёт конфиги в `/opt/familytraffic/data/clients/<name>/`

### Показать пользователя

```bash
sudo familytraffic show-user <name>
```

Выводит URI, QR код, SOCKS5/HTTP прокси URI (если прокси включён).

### Список пользователей

```bash
sudo familytraffic list-users
```

### Удалить пользователя

```bash
sudo familytraffic remove-user <name>
```

### Перегенерировать клиентские файлы

```bash
sudo familytraffic regenerate <name>
```

Пересоздаёт клиентские файлы (`vless_uri.txt`, `vless_qr.png`, proxy-конфиги) на основе **текущих настроек сервера** — IP, Reality ключей, shortId из `users.json`.

Нужно запускать после:
- **Миграции на новый сервер** — если изменился IP или были сгенерированы новые Reality ключи (`pbk`)
- **Смены домена** — для обновления proxy URI
- **Ручного изменения** `xray_config.json` или `keys/public.key`

Для всех VPN-пользователей сразу:
```bash
sudo familytraffic list-users | grep -oP '(?<=  )\S+' | xargs -I{} sudo familytraffic regenerate {}
```

После регенерации файлы находятся в `/opt/familytraffic/data/clients/<name>/` — раздайте пользователям новые ссылки.

> **Важно:** После смены Reality ключей все клиенты должны обновить конфиг в приложении. Старые ссылки с устаревшим `pbk` работать не будут.

### Миграция на XTLS Vision

Если на сервере есть пользователи без поля `flow` (созданные до v5.25):

```bash
sudo familytraffic migrate-vision
```

---

## 4. Подключение клиентов

### Получить URI

```bash
sudo familytraffic show-user <name>
```

URI имеет формат:
```
vless://UUID@SERVER:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLIC_KEY&sid=SHORT_ID&type=tcp#name
```

### Рекомендуемые приложения

| Платформа | Приложение | Протокол |
|---|---|---|
| Android | v2rayNG | VLESS Reality, WS, gRPC |
| iOS | v2rayTun | VLESS Reality, WS, gRPC |
| iOS | Shadowrocket | VLESS Reality |
| Windows | v2rayN | VLESS Reality, WS, gRPC |
| macOS / Linux | v2rayA | VLESS Reality, WS |

Импортируйте URI через QR код или вставкой в буфер обмена.

### Настройки клиента (вручную)

| Параметр | Значение |
|---|---|
| Protocol | VLESS |
| Address | IP или домен сервера |
| Port | 443 |
| UUID | из `vless show-user` |
| Flow | xtls-rprx-vision |
| Security | reality |
| SNI | домен маскировки (например, `www.microsoft.com`) |
| Fingerprint | chrome |
| Public Key | из `vless show-user` |
| Short ID | из `vless show-user` |
| Network | tcp |

---

## 5. SOCKS5 и HTTP прокси

Прокси использует TLS-терминацию через nginx (внутри контейнера `familytraffic`). Нужен домен с сертификатом.

### Схемы подключения

```
SOCKS5:  socks5s://username:password@DOMAIN:1080
HTTP:    https://username:password@DOMAIN:8118
```

`vless show-user <name>` выводит готовые URI для обоих протоколов.

### Проверить подключение

```bash
curl --socks5 username:password@DOMAIN:1080 https://ifconfig.me
curl --proxy https://username:password@DOMAIN:8118 https://ifconfig.me
```

### Настройка в инструментах

**Git:**
```bash
git config --global http.proxy socks5s://username:password@DOMAIN:1080
```

**npm:**
```bash
npm config set proxy https://username:password@DOMAIN:8118
```

**Docker daemon** (`/etc/docker/daemon.json`):
```json
{
  "proxies": {
    "https-proxy": "https://username:password@DOMAIN:8118"
  }
}
```

Готовые файлы конфигурации для каждого пользователя — в `/opt/familytraffic/data/clients/<name>/`.

---

## 6. Tier 2 транспорты (WS / XHTTP / gRPC)

Tier 2 транспорты используют TLS-терминацию через Nginx http-блок (порт 8448, loopback).
Требуют отдельного поддомена и сертификата для каждого транспорта.

### Архитектура Tier 2

```
Client → TCP:443 → familytraffic (nginx stream, ssl_preread)
  └─ SNI ws.domain → 127.0.0.1:8448 (nginx http block, inside familytraffic)
       └─ proxy_pass → 127.0.0.1:8448 (xray WS/XHTTP/gRPC plaintext)
```

### Включить транспорт

```bash
sudo familytraffic add-transport ws   ws.yourdomain.com
sudo familytraffic add-transport xhttp xhttp.yourdomain.com
sudo familytraffic add-transport grpc  grpc.yourdomain.com
```

Команда:
- Добавляет inbound в `xray_config.json` (не затрагивает существующих пользователей)
- Обновляет `nginx.conf`: SNI map + http server block
- Перезагружает nginx внутри контейнера (zero-downtime via supervisorctl)

### Список активных транспортов

```bash
sudo familytraffic list-transports
```

### Отключить транспорт

```bash
sudo familytraffic remove-transport ws
```

### URI для Tier 2

URI генерируется функцией `generate_transport_uri()`. Пример для WebSocket:
```
vless://UUID@ws.domain:443?encryption=none&security=tls&sni=ws.domain&fp=chrome&type=ws&path=%2Fvless-ws#name-ws
```

### Совместимость

| Транспорт | Android (v2rayNG) | iOS (v2rayTun) | Windows (v2rayN) |
|---|---|---|---|
| WebSocket | ✅ | ✅ | ✅ |
| XHTTP | ✅ | ⚠️ требует проверки | ✅ |
| gRPC | ✅ | ✅ | ✅ |

---

## 7. Reverse proxy

Reverse proxy открывает внешний сайт через ваш поддомен без VPN. Требует домен.

### Добавить

```bash
sudo familytraffic-proxy add
```

Интерактивный wizard запросит:
- Поддомен (например, `claude.yourdomain.com`)
- Целевой сайт (например, `claude.ai`)
- Email для сертификата

После добавления сайт доступен по `https://claude.yourdomain.com`.

### Управление

```bash
sudo familytraffic-proxy list              # Список всех routes
sudo familytraffic-proxy show <domain>     # Детали конкретного route
sudo familytraffic-proxy remove <domain>   # Удалить route
```

---

## 8. External proxy

External proxy — upstream proxy, через который Xray пробрасывает трафик.

### Server-level: все пользователи через один proxy

```bash
# Добавить proxy
sudo familytraffic-external-proxy add
# Wizard запросит: тип (socks5/http), адрес, порт, credentials

# Активировать
sudo familytraffic-external-proxy switch <proxy-id>
sudo familytraffic-external-proxy enable

# Статус
sudo familytraffic-external-proxy status
```

### Per-user: у каждого пользователя свой proxy

```bash
# Назначить proxy пользователю
sudo familytraffic set-proxy alice proxy-id

# Вернуть на direct routing
sudo familytraffic set-proxy alice none

# Показать назначение
sudo familytraffic show-proxy alice

# Список всех назначений
sudo familytraffic list-proxy-assignments
```

Per-user proxy работает только для VLESS (email-based routing). SOCKS5/HTTP прокси не поддерживают user-based routing.

---

## 9. Обновление сертификатов

For fresh TLS proxy installations, the host's `certbot.timer` checks whether the certificate is due. If a renewal is due, its pre-hook temporarily allows TCP 80 through the active IPv4 and IPv6 UFW chains for the HTTP-01 challenge. The post-hook removes those rules after success or failure. The kernel stops matching the temporary rules after 15 minutes if Certbot is interrupted. Existing operator rules still apply. On successful issuance for the running proxy, the deploy hook reloads nginx.

Inspect the schedule and the most recent run:

```bash
systemctl list-timers certbot.timer
sudo journalctl -u certbot.service
```

When testing with a public Let's Encrypt installation, exercise the staging CA with the certificate's actual name:

```bash
sudo certbot renew --cert-name YOUR_DOMAIN --dry-run
```

---

## 10. Диагностика

### Статус

```bash
sudo familytraffic status           # Контейнеры, пользователи, прокси, транспорты
docker ps                   # Детальный статус контейнеров
```

### Логи

```bash
sudo familytraffic logs xray        # Xray логи
sudo familytraffic logs nginx       # Nginx логи
sudo familytraffic logs all         # Все логи
docker logs familytraffic --tail 50
docker logs familytraffic --tail 50
```

### Тесты безопасности

```bash
sudo familytraffic test-security            # Полный набор тестов
sudo familytraffic test-security --quick    # Без packet capture
```

### Проверка конфигурации

```bash
# Nginx
docker exec familytraffic nginx -t

# Xray JSON
jq empty /opt/familytraffic/config/xray_config.json && echo "OK"

# Порты
sudo ss -tulnp | grep -E '443|1080|8118'
```

### Частые проблемы

**Xray unhealthy — неправильный порт**

Xray должен слушать на `8443`, не `443`. Проверить:
```bash
jq '.inbounds[0].port' /opt/familytraffic/config/xray_config.json  # должно быть 8443
```

**Nginx не запускается**

```bash
docker exec familytraffic nginx -t  # покажет ошибку в конфиге
docker logs familytraffic --tail 30
```

**Нет интернета в контейнерах (UFW блокирует Docker)**

```bash
# Проверить
docker exec familytraffic ping -c 1 8.8.8.8

# Исправить — добавить в /etc/ufw/after.rules Docker-цепочки, затем:
sudo ufw reload
```

**Cert renewal падает — nginx не запущен внутри familytraffic**

```bash
docker exec familytraffic supervisorctl start nginx
# Затем повторить:
RENEWED_DOMAINS="domain" sudo familytraffic-cert-renew
```

---

## 11. Удаление

```bash
sudo /opt/familytraffic/scripts/vless-uninstall
```

Создаёт резервную копию в `/tmp/familytraffic_backup_YYYYMMDD/`, затем удаляет:
- `/opt/familytraffic/`
- Docker-контейнеры и volumes
- UFW-правила
- Симлинки в `/usr/local/bin/`

---

## 12. Обновление версии

### Как устроено версионирование

CI собирает и публикует образ в GHCR с двумя тегами:
- `:latest` — всегда указывает на последний билд
- `:<version>` — зафиксированная версия (например, `1.1.4`)

Версия читается из файла `VERSION` в корне репозитория. Изменение `VERSION` является **единственным триггером** для запуска сборки при пуше в ветку `test`.

### Как выпустить новую версию

**1. Обновить файл VERSION:**

```bash
echo "1.2.0" > VERSION
```

Формат: `MAJOR.MINOR.PATCH` (например, `1.1.4`, `1.2.0`, `2.0.0`).

**2. Зафиксировать и запушить в ветку `test`:**

```bash
git add VERSION
git commit -m "chore: bump version to 1.2.0"
git push origin test
```

После пуша CI автоматически:
- Собирает Docker-образ
- Публикует `ghcr.io/<owner>/familytraffic:latest` и `ghcr.io/<owner>/familytraffic:1.2.0`
- Отправляет уведомление в Telegram

**3. Обновить сервер:**

```bash
cd /opt/familytraffic
docker compose pull
docker compose up -d
```

Контейнер поднимется с тегом, указанным в `/opt/familytraffic/.env` → `FT_IMAGE_TAG` (по умолчанию `latest`).

### Установка конкретной версии

Если нужно зафиксировать сервер на определённой версии вместо `latest`:

```bash
# При первичной установке
FT_IMAGE_TAG=1.2.0 sudo ./install.sh

# На уже установленном сервере
sed -i 's/^FT_IMAGE_TAG=.*/FT_IMAGE_TAG=1.2.0/' /opt/familytraffic/.env
cd /opt/familytraffic && docker compose pull && docker compose up -d
```

### Откат на предыдущую версию

```bash
sed -i 's/^FT_IMAGE_TAG=.*/FT_IMAGE_TAG=1.1.4/' /opt/familytraffic/.env
cd /opt/familytraffic && docker compose pull && docker compose up -d
```

Убедиться, что образ с нужным тегом существует в реестре:
```bash
docker manifest inspect ghcr.io/<owner>/familytraffic:1.1.4
```

## Proxy authentication protection

Public proxy ports use UFW ALLOW rules. TCP connection frequency is not an authentication signal. The dedicated `familytraffic-proxy-auth` jail counts credential mismatches instead. Existing project-managed LIMIT rules are reconciled during the security migration. Custom source restrictions require operator review.

Check the effective configuration after installation or an image-only update:

```bash
sudo familytraffic-security check
```

A nonzero result means protection has not been verified. Resolve the diagnostic before treating deployment as successful. General process health alone does not prove authentication, source attribution, or bans.

The proxy client address may change. No fixed client-IP allowlist is required. Fifteen credential failures in 600 seconds ban the source IP on enabled proxy ports for 3600 seconds. An IP ban affects all clients sharing that public NAT address.

The v2 authentication journal records the supplied username for parsed HTTP and SOCKS credential mismatches. This name is unverified. Missing credentials and malformed requests retain their existing counting behavior. Passwords and full authorization headers are not recorded.

```text
2026-11-05T12:00:00Z FT_AUTH_FAILURE protocol=http src=192.0.2.10 username="ivan" truncated=false
```

Read recent authentication failures as an administrator:

```bash
sudo tail -n 100 /opt/familytraffic/logs/xray/auth.log
```

Names use Go ASCII string quoting, including escaped controls and non-ASCII characters. Only the first 128 input bytes are retained; `truncated=true` marks an incomplete name. The log remains mode 0600 with weekly rotation and four retained archives.

Deploy v2 with the matching `familytraffic-security` script and libraries. Reconciliation accepts only exact historical managed jail/filter files, preserves the operator `.local` file, and verifies the effective threshold of 15. Customized managed files still require review. The v2 capability check rejects old images; use the existing transaction rollback to restore the previous image and policy together.

Inspect the jail without displaying credentials:

```bash
sudo fail2ban-client status familytraffic-proxy-auth
```

Use controlled clients in an isolated test environment for failure-to-ban tests. Do not trigger a ban from the active administrative source on a shared host.

## Interrupted installation before CLI setup

The installer loads `common.sh` before orchestration. User-management imports use
`USER_MANAGEMENT_LIB_DIR` and preserve the installer's readonly `SCRIPT_DIR`.
Users database and proxy whitelist initialization stop if timestamp persistence fails.

If installation stops before CLI setup, `familytraffic` is not installed yet.
Do not use `add-user` to resume an incomplete installation. Preserve the incomplete
`/opt/familytraffic` directory before starting a fresh installation. Do not move an
active deployment: use `familytraffic-security reconcile` for existing deployments.

If sudo reports `unable to resolve host`, check that `/etc/hosts` contains the
hostname from `/etc/hostname`. This host configuration is separate from CLI setup.

Public proxy installation requires active UFW protection. The installer checks
this prerequisite after parameter collection, before certificates and deployment
files are created. Allow the server's actual SSH port before enabling UFW, then
retry installation. Reloading an inactive UFW does not activate it.

The proxy security transaction also requires an image with authentication-journal
support. Older `latest` images fail capability validation. Release `1.2.2` publishes
the v2 username-journal image through the `test` branch pipeline; do not bypass this check.

CLI installation resolves repository sources from the absolute library directory
captured when orchestration loads. Deployment may change the current directory
without changing where CLI source files are found.

## Safe user removal

`familytraffic remove-user` can remove the last and all users. When no proxy users
remain, selected proxy settings stay in place and proxy destinations are locked.
Adding a new proxy-enabled user reactivates authenticated access. Account removal
and the empty-state lock are staged together before live configuration publication.

Removal holds the existing user database lock through configuration validation,
application, and database commit. The database and client exports remain unchanged
until Xray accepts the new configuration. If configuration application or database
persistence fails, the command reports failure and restores saved configuration
without replacing bind-mounted file inodes. If recovery cannot reload Xray or
restore a file, the command reports the problem and retains private recovery files
for operator action. Do not treat a failed command as successful removal.

Fail2ban can temporarily block the client address after repeated authentication
failures. A healthy container and open UFW ports do not imply that a banned client
can connect. Verify the credentials before explicitly removing an address ban.
