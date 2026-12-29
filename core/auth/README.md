# Сервер авторизации

Язык: Go. Сервер OAuth 2.0/2.1: вход через Яндекс ID и GitHub, выдача и обновление токенов. Задачи AUT-01 — AUT-31.

## Планируемая структура

Папки создаются по мере появления кода.

| Путь | Содержимое |
|---|---|
| `cmd/auth/` | `main.go`: запуск сервера |
| `internal/config/` | чтение настроек из переменных окружения |
| `internal/model/` | клиенты, пользователи, ключи, сессии |
| `internal/storage/` | база данных и хранилище состояний |
| `internal/handler/` | обработчики HTTP-запросов |
| `internal/token/` | JWT, ключи подписи, JWKS |
| `internal/idp/` | Яндекс ID и GitHub |
| `migrations/` | SQL-миграции |

Тесты (`*_test.go`) лежат рядом с проверяемым кодом.

## Эндпоинты для других модулей

| Адрес | Назначение |
|---|---|
| `/.well-known/oauth-authorization-server` | метаданные сервера |
| `/oauth2/jwks` | публичные ключи для проверки токенов |
| `/oauth2/authorize` | начало входа |
| `/oauth2/device/authorize`, `/oauth2/device/confirm` | вход по коду устройства |
| `/oauth2/token` | выдача и обновление токенов |
| `/users/me`, `/users/{user_id}`, `/users/me/logout` | профили и выход |
| `/admin/clients`, `/admin/users` | администрирование |

## Открытый вопрос

В AUT-04 и AUT-04.1 для `scope` перечислены значения `grant_types`. По AUT-01 это `admin:read:write`, `core:read:write`, `mcp:read:write`. Уточнить у преподавателя.
