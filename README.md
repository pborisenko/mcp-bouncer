# OAuth-сервер для удалённых MCP-серверов

Автономный сервер для одного владельца и нескольких MCP-ресурсов. OAuth и данные SQLite находятся в одном Go-процессе. Существующие Python MCP-серверы остаются отдельными процессами и проверяют токены через introspection.

## Совместимость с ChatGPT

Сверено 3 декабря 2026 года. ChatGPT поддерживает динамическую регистрацию (DCR). Для обнаружения OAuth клиент получает Protected Resource Metadata на домене MCP, затем читает метаданные сервера авторизации, использует Authorization Code с PKCE S256 и передаёт `resource` в запросах авторизации и обмена кода. OAuth-сервер объявляет поддержку RFC 9207 и возвращает точный `iss` в успешных и ошибочных ответах, отправляемых на проверенный redirect URI. Это соответствует условиям OpenAI для стабильного callback. Скопируйте точный redirect URI со страницы управления подключением ChatGPT. [Документация OpenAI](https://developers.openai.com/plugins/build/auth)

Профиль реализует OAuth 2.1 Authorization Code с DCR, в том числе для публичных клиентов и клиентов с секретом. Поддерживаются RFC 7591, 8414, 9728, 8707, 7662, 7009 и 9207 в объёме описанного профиля. MCP 2026-07-28 рекомендует CIMD и сохраняет DCR для обратной совместимости. В ChatGPT выберите DCR. Сервер объявляет доступные ему механизмы в метаданных. [Спецификация MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) · [Проект OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13)

## Сборка и установка на Linux

Нужен Go 1.26 с актуальными исправлениями. Для загрузки модулей используйте доступный репозиторий Go. После сборки для работы Go-сервиса достаточно бинарника и каталога SQLite.

```sh
go mod download
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' -o mcp-oauth .
sudo install -m 0755 mcp-oauth /usr/local/bin/mcp-oauth
sudo install -m 0644 oauth.service /etc/systemd/system/oauth.service
sudo install -m 0600 examples/oauth.env.example /etc/mcp-oauth.env
```

Запустите `./mcp-oauth hash-password` в терминале и вставьте выведенный bcrypt-хеш в `OAUTH_PASSWORD_HASH`. Команда читает пароль без эха, запрашивает подтверждение и принимает до 72 байт. Для каждого MCP-ресурса отдельно вызовите `./mcp-oauth introspection-key` и вставьте ключ в `OAUTH_RESOURCES` и в конфигурацию соответствующего MCP-процесса.

```sh
sudoedit /etc/mcp-oauth.env
sudo systemctl daemon-reload
sudo systemctl enable --now oauth.service
curl --fail http://127.0.0.1:9000/health
sudo journalctl -u oauth.service -n 30
```

systemd выделяет службе пользователя и каталог `/var/lib/mcp-oauth`, который сохраняется при перезапуске. Для установки без systemd используйте отдельный доступный на запись каталог базы с правами `0700`. Для резервного копирования работающей базы используйте SQLite Backup API или команду SQLite `.backup`, которая учитывает WAL.

## Конфигурация Go-сервера

| Переменная | Значение |
|---|---|
| `OAUTH_ISSUER` | Обязательный публичный HTTPS origin, например `https://auth.example.org`, без завершающего слеша |
| `OAUTH_LISTEN` | Loopback IP и порт. По умолчанию `127.0.0.1:9000` |
| `OAUTH_USER` | Обязательный логин владельца. Он же `sub` в introspection |
| `OAUTH_PASSWORD_HASH` | Обязательный bcrypt-хеш с cost 12–15 |
| `OAUTH_DB` | Путь к файлу SQLite. По умолчанию `oauth.sqlite` в рабочем каталоге |
| `OAUTH_CODE_TTL` | Срок жизни одноразового кода. По умолчанию `5m` |
| `OAUTH_ACCESS_TTL` | Срок жизни access-токена. По умолчанию `1h` |
| `OAUTH_REFRESH_TTL` | Максимальный срок обновления от первоначальной выдачи. По умолчанию `720h` |
| `OAUTH_RESOURCES` | JSON-объект, где ключ — точный HTTPS URL MCP-ресурса, значение — уникальный ключ introspection |
| `OAUTH_REDIRECT_URIS` | JSON-массив разрешённых точных HTTPS redirect URI без query и fragment |
| `OAUTH_LOG_LEVEL` | `DEBUG`, `INFO`, `WARN` или `ERROR`. По умолчанию `INFO` |

При обновлении сервер выдаёт новый refresh-токен в пределах исходного срока сессии. Повторное предъявление использованного refresh-токена отзывает всю связанную цепочку, включая access-токены. Клиенту следует выполнять одно обновление за раз и сохранять новый refresh-токен из каждого успешного ответа. До истечения срока цепочки сервер хранит хеши использованных refresh-токенов для выявления повторов. Для всех ресурсов используется scope `mcp`, а разделение обеспечивается точным значением `resource` и ключом introspection каждого ресурса. При удалении ресурса из конфигурации его токены перестают проходить проверку. Смена пароля сохраняет выданные токены.

## HTTP endpoints

| Метод и путь | Назначение |
|---|---|
| `GET /.well-known/oauth-authorization-server` | Метаданные OAuth и поддерживаемые механизмы |
| `GET /.well-known/oauth-protected-resource[/…]` | Метаданные MCP-ресурса на его домене |
| `GET /authorize`, `POST /authorize` | Запрос OAuth, форма входа и согласие |
| `POST /register` | DCR, тело JSON |
| `POST /token` | Обмен кода или обновление токенов |
| `POST /introspect` | Проверка access-токена от имени MCP-ресурса |
| `POST /revoke` | Отзыв токена от имени OAuth-клиента. Передайте `token` и используйте метод аутентификации, указанный при DCR |
| `GET /health` | Доступность приложения и SQLite |

Запросы к `/token`, `/introspect` и `/revoke` используют `application/x-www-form-urlencoded`. Для обмена кода требуется точный `resource`. При обновлении передайте тот же `resource`; без него сервер использует ресурс исходного разрешения.

## Nginx и Python FastMCP

В [examples/nginx.conf](examples/nginx.conf) показаны два HTTPS virtual host. Замените домены и пути сертификатов, добавьте блоки в существующую конфигурацию Nginx и выполните `sudo nginx -t && sudo systemctl reload nginx`. Для MCP сохраните внешний `Host`, URL и путь в метаданных. Например, для `https://mcp.example.org/mcp` discovery находится по `https://mcp.example.org/.well-known/oauth-protected-resource/mcp`. Пример публикует его из Python. Чтобы отдать это же discovery из Go, укажите порт 9000 в соответствующем location и сохраните внешний `Host`.

`/introspect` в примере доступен по loopback. Для Python на другом хосте используйте защищённый HTTPS-адрес, доступный этому хосту, и задайте `MCP_INTROSPECTION_URL`. Introspection принимает HTTP Basic, где имя пользователя — URL ресурса, закодированный как form-компонент, а пароль — ключ этого ресурса. В POST передаётся параметр `token`. Для неизвестного токена, refresh-токена, чужого ресурса или отозванного токена сервер возвращает `{"active":false}`.

Пример использует FastMCP из официального Python SDK. OAuth применяется на уровне HTTP-транспорта ко всем инструментам, включая `ping`. Установите зависимости в отдельное окружение.

```sh
python3 -m venv .venv
.venv/bin/pip install 'mcp==1.30.0' 'uvicorn==0.55.0'
```

Передайте процессу через его конфигурацию `OAUTH_ISSUER`, `OAUTH_USER`, `MCP_RESOURCE` (например, `https://mcp.example.org/mcp`) и `MCP_INTROSPECTION_KEY`. Храните файл окружения с ключом с правами `0600`. Запустите пример из корня проекта.

```sh
.venv/bin/uvicorn --app-dir examples fastmcp_server:app \
  --host 127.0.0.1 --port 9100 --no-access-log
```

Для существующего FastMCP передайте его ASGI-приложение Streamable HTTP в `ProtectedMCP`. В примере middleware проверяет `active`, `iss`, `sub`, `aud`, `exp` и scope на каждом запросе. При отсутствии или недействительности токена возвращается HTTP 401 с `WWW-Authenticate` и ссылкой на discovery. При недостаточном scope возвращается HTTP 403, а при недоступности introspection — HTTP 503. Включите проверку на всех маршрутах, предоставляющих доступ к этому ресурсу.

## Проверка

```sh
CGO_ENABLED=0 go test -v ./...
.venv/bin/python examples/smoke_test.py ./mcp-oauth
```

Go-тесты проверяют discovery, DCR, CSRF, ограничение попыток входа, неверный пароль, строгий redirect URI, PKCE, конкурентный обмен одного кода, изоляцию ресурсов, истечение срока, отзыв, ротацию, обнаружение повторного использования refresh-токена и сохранение действующего токена после повторного открытия SQLite. Smoke-тест согласует версию MCP 2025-11-25 с Python SDK 1.30.0, запускает собранный Go-сервер и вызывает инструмент `ping` через Python ASGI-приложение FastMCP, затем отзывает refresh-токен и проверяет HTTP 401.

Для проверки с ChatGPT подключите опубликованный MCP URL в интерфейсе разработки подключений ChatGPT, выберите OAuth с DCR, выполните вход и вызовите `ping`. Подтвердите, что точный redirect URI из интерфейса присутствует в allowlist. Локальный smoke-тест проверяет протокол и Python-интеграцию. Подключение из ChatGPT, публичный HTTPS и запуск службы systemd на целевом сервере требуют проверки после развёртывания. [Инструкция OpenAI по подключению и тестированию](https://developers.openai.com/plugins/deploy/connect-chatgpt)
