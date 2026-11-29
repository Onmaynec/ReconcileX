# ReconcileX v0.12.0 — Enterprise Security

## Модель доверия и переход

Сначала остановите старые процессы, сделайте проверенный архив и обновите код/образ. Alembic `0007_enterprise_security` добавляет пять таблиц и признак service principal, не переписывает финансовые данные. Все JWT 0.11 и старше без `sid` отклоняются: запланируйте повторный вход. Downgrade схемы запрещён: восстановите проверенный предыдущий архив в отдельное окружение.

Базовый Compose остаётся совместимым с `JWT_SECRET[_FILE]` для разработки. **Для промышленного контура** включите enterprise overlay, TLS и файловые секреты, назначьте собственные роли и источники. В enterprise-профиле TOTP обязателен по умолчанию для всех человеческих ролей; security_admin обязан использовать TOTP либо подтверждённый OIDC даже в базовой конфигурации. Примените защиту внешнего периметра, не открывайте API напрямую.

Человек без второго фактора получает ограниченную bootstrap-сессию, позволяющую только настроить MFA, сменить собственный пароль или отозвать собственные сессии. До подтверждения фактора финансовые и административные операции запрещены. Парольный вход с активным TOTP всегда требует одноразовый код, независимо от настроек обязательности. Допустимо окно ±30 с, использованный шаг не принимается повторно, включение/отключение отзывает все сессии. Серверы должны синхронизировать время.

## Секреты / внешняя инъекция

```sh
docker compose -f compose.yaml -f compose.secrets.yaml -f compose.enterprise.yaml -f compose.tls.yaml up --build -d
```

Задайте `ENTERPRISE_SECRETS_DIR` (выделенная защищённая директория хоста, не Git); оператор платформы либо Vault Agent формирует файлы:

- `jwt_keyring.json`: JSON `{"active":"signing-2026-01","keys":{"signing-2026-01":"<случайный секрет не менее 32 байт>"}}`.
- `mfa_keyring.json`: та же структура, но ключи — независимые значения Fernet, создаваемые `Fernet.generate_key()`. Не используйте JWT-ключ как ключ шифрования.
- `oidc_client_secret`: только при включённом OIDC.

Приложение читает секреты заново; атомарная замена файла в смонтированной **директории** видна без перезапуска. При неверном формате, отсутствии ключа либо конфликтующих источниках fail closed. Доступ к API-каталогу имеет только UID/GID контейнера (10001) и оператор секретов; например, ACL либо собственник root, выделенная группа 10001, директория 0750, файлы 0440. Не передавайте signing/MFA/OIDC credentials в worker, migrate или backup. Не включайте их в журналы/артефакты. Основные DB/S3/off-site ключи по-прежнему передаются через соответствующие `*_FILE`.

Шаблон [Vault Agent](security/vault-agent.hcl.example) демонстрирует внешнее хранение KV v2 и файловое представление. Настройте workload identity, TLS доверия и read-only политику на точный путь. Агент — отдельный host/deployment service; API не получает токен Vault. Шаблон требует адаптации к реальной инфраструктуре и не является подтверждением работы конкретного Vault-кластера. Для DB/S3 ротации используйте согласованное обновление credentials и restart сервисов в OPERATIONS.md, не заменяйте пароль PostgreSQL только в файле.

### Ротация

1. Signing: добавьте новый `kid`, сохранив старый ключ, переключите `active`. JWT проверяется по allowlist `kid` и HS256, sid и epoch в БД, точным issuer/audience. Через 8 часов (максимум жизни сессии) удалите старый ключ. При компрометации удалите сразу, повторный вход обязателен.
2. MFA: добавьте отдельный новый ключ, переключите active, оставьте оба. Выполните при стабильном keyring `docker compose ... run --rm --no-deps api python -m ops.security_admin reencrypt-mfa`. Секреты перешифровываются транзакционно. Сохраните прежние ключи в защищённом хранилище для восстановления архивов; не удаляйте единственную копию нужного ключа.
3. Service token: новый токен (с независимым TTL), переключение клиента, отзыв старого. В БД только SHA-256 случайных 256-битных токенов.
4. OIDC: ротация client secret через IdP/agent; новая конфигурация инвалидирует незавершённые PKCE-транзакции.

## Роли и операции

Существующие пять ролей сохраняют финансовые права в рамках SourceGrant. Администратор конфигурации управляет источниками, профилями, правилами, пользователями, периодами и grants; он не импортирует данные, не создаёт/утверждает соответствия и не закрывает период. Новый **security_admin** отдельно управляет жизненным циклом сервисных аккаунтов, OIDC-заявками, отзывом токенов и собственно security events. Ему запрещены финансовые API и выдача SourceGrant, выпуск токенов, доступ к файлам/отчётам. Старый admin не может reset/disable/enable security_admin или сервисный аккаунт.

Bootstrap выполняется доверенным хостовым оператором (interactive getpass, либо временный `BOOTSTRAP_PASSWORD_FILE`):

```sh
docker compose -f compose.yaml -f compose.secrets.yaml -f compose.enterprise.yaml run --rm --no-deps api python -m ops.security_admin bootstrap --username security-officer
```

| Операция | Маршрут (префикс /api/v1) | Кто |
|---|---|---|
| Вход | POST /auth/token | пароль + otp для MFA |
| Сессии | GET /auth/sessions; POST /auth/sessions/{session_id}/revoke | владелец, только свои |
| Выход со всех устройств | POST /auth/logout-all | владелец |
| TOTP | GET /auth/mfa; POST /auth/mfa/setup, /confirm, /disable | владелец, пароль, подтверждение OTP |
| Сервисный субъект | POST /security/accounts; /security/accounts/{user_id}/disable, /enable | security_admin |
| Источники сервиса | POST /admin/grants; /admin/grants/revoke | admin |
| Выпуск read token | POST /service-accounts/{user_id}/tokens | controller с теми же grants |
| Метаданные / отзыв | GET /security/accounts/{user_id}/tokens; POST /security/tokens/{token_id}/revoke | security_admin |
| SSO заявка | POST /security/accounts/{user_id}/oidc | security_admin |
| Подтверждение заявки | POST /auth/oidc/approve | владелец, пароль, TOTP если включён |
| SSO | POST /auth/oidc/start; POST /auth/oidc/complete | публичный строго проверенный exchange |

`POST /auth/mfa/setup` с password возвращает secret/otpauth_uri на 10 минут, их нельзя журналировать. `/confirm` требует password и otp. Утрата устройства — только офлайн recovery доверенным операторам с двухсторонней проверкой личности: `python -m ops.security_admin reset-mfa --username USER --confirm-username USER`; все старые сессии отозваны, обязательная роль остаётся заблокированной до настройки MFA. Офлайн `unlink-oidc` аналогично отключает привязку. Эти команды не доступны через HTTP; выполнение фиксируется в append-only audit. Запланируйте `prune` для просроченного технического состояния (30 дней, аудит сохраняется).

### Сервисный токен

1. security_admin создаёт субъект (пароль не выдаётся и password/OIDC login невозможен).
2. admin даёт ему точечные SourceGrant.
3. controller выпускает токен только для пересечения своих грантов и grants сервиса. Пример тела:
```json
{"name":"ledger-reader","scopes":["sources:read","records:read","reports:read"],"source_ids":["00000000-0000-0000-0000-000000000001"],"ttl_hours":24}
```
TTL 1–720 часов; доступна ограниченная allowlist: sources:read, periods:read, records:read, reports:read, issues:read, groups:read. Отдельные raw downloads, CSV export, audit, финансовые изменения и auth/admin endpoints запрещены. Токен связан с указанными source IDs навсегда; добавление grant не расширяет его область. Отзыв grant немедленно ограничивает последующие запросы, disable/re-enable не оживляет старый токен. При восстановлении архива на свежую БД все bearer-credentials и pending OIDC flow инвалидируются на целевой базе.

## OIDC

Установите OIDC_ENABLED=1, OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_AUTHORIZATION_ENDPOINT, OIDC_TOKEN_ENDPOINT, OIDC_JWKS_URI, OIDC_REDIRECT_URI (HTTPS callback доверенного клиента), OIDC_REQUIRED_ACR (точное assurance значение IdP, которое действительно требует MFA). Приложение принимает только явно настроенный HTTPS issuer/endpoints; TLS проверяется, redirects запрещены, RS256 и уникальный RSA kid (>=2048 bit); обязательны issuer/aud/sub/exp/iat/nonce/acr, azp при нескольких audiences. Никакого связывания по email, JIT provisioning и чтения пользовательских JWKS URL.

security_admin предлагает привязку по неизменяемому sub и issuer, пользователь подтверждает точную пару с текущим паролем и активным TOTP; local_login_disabled можно выбрать только при подтверждении той же заявки. Уже подтверждённую привязку нельзя менять через администратора. IdP должен назначать конкретный ACR только после MFA; неправильный ACR — отказ.

Клиент вызывает start, хранит state и browser_secret в памяти своей сессии (не логи/URL), переходит по authorization_url, на строго зарегистрированном callback сверяет state и отправляет code/state/browser_secret в complete. PKCE S256 verifier и nonce хранятся на сервере 5 минут; обмен одноразовый даже при сетевой ошибке. ID token проверяется сервером, токены IdP не выдаются клиенту. Login CSRF защищается сверкой state и независимым browser_secret; клиент должен выполнять эту проверку. Интерактивная веб-панель не включена в backend, интеграции клиента нужны отдельные испытания.

## Автоматическая приёмка

- Закрытая матрица HTTP в `app/access_policy.py` проверяет покрытие реального OpenAPI, отрицательные сценарии каждой роли и отсутствие изменения финансовых таблиц. Проверки на уровне объекта и источника остаются в бизнес-обработчиках. Запрещённые файловые запросы журналируются. API не гарантирует прерывание уже начатой операции при отзыве credentials; последующие запросы отклоняются.
- SCA pip-audit (включая транзитивные зависимости), SAST Bandit (moderate/high с высокой/средней уверенностью), Trivy проверяет развернутые образы и формирует SBOM CycloneDX. Любая известная SCA-уязвимость или fixable high/critical container finding блокирует релиз; полный список high/critical, включая unfixed, публикуется отдельным CI artifact. Отсутствие findings не доказывает отсутствие уязвимостей. Unfixed findings требуют независимой оценки и блокируют допуск production до решения.
- CI TLS использует собственный тестовый CA/сертификат с SAN и клиентскую проверку сертификата, отвергает недоверенный сертификат и проверяет response headers/ограничение входа.

Реальный внешний Vault/IdP, удостоверенный публичным CA домен и firewall, отдельные привилегированные DB-роли, эксплуатационный security review, сценарии целевых нагрузок и оценка непропатченных CVE остаются условием закрытия **Issue #4**. Независимый аудит не объявляется завершённым на основании автотестов. Issue #6 (физически независимый DR) также остаётся открытым.

### Базовые образы и результаты Trivy

Первый scan обнаружил исправимые OS/Go CVE старых Nginx 1.27 и PostgreSQL base images. Для обновления используются Python 3.12.16 Alpine 3.24, PostgreSQL 16.16 (та же major, без преобразования формата данных), Nginx stable 1.30.8 Alpine slim, `apk upgrade` при сборке. Postgres использует штатный Alpine `su-exec` вместо устаревшего Go-бинарника gosu, а backup не включает неиспользуемый gosu. Backup сохраняет UID/GID 999 из Debian-образа v0.11, поэтому существующие backup_data volumes остаются доступными без chmod/chown. CI проверяет оба идентификатора.

Trivy может отнести CVE-2026-39414 к модулю github.com/minio/minio внутри SILO, поскольку форк сохраняет исходное имя модуля. Это оставляется в полном отчёте; [официальная таблица SILO](https://silo.pigsty.io/about/security-advisories/) указывает исправление 3252d5b7f и SIMD follow-up fd69c89d0, присутствующий в [пинованном релизе](https://github.com/pgsty/silo/compare/fd69c89d0...RELEASE.2026-11-12T00-00-00Z). Это подтверждение наличия исправления в исходной истории, но не независимый аудит сборки. Сохраняйте SILO внутри backend-сети.
