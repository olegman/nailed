# NailedLab — проверка CryptoTokenKit на домашнем Mac

Отдельное приложение и расширение для Apple Silicon, macOS 14+ и Xcode 16+.
Цель — узнать, видит ли OpenVPN Connect 3.9.2 тестовый сертификат в Hardware Tokens.
Полный TLS-туннель здесь не проверяется. На рабочем Mac ничего запускать не нужно.

## Запуск с Personal Team

1. На домашнем Mac открой Xcode → Settings → Accounts (или Apple Accounts).
   Добавь Apple Account и проверь, что доступна Personal Team.
2. В Terminal выполни блок целиком. Он клонирует ветку в новую временную папку,
   создаст профиль только для импорта, покажет его в Finder и откроет проект.

```bash
(
  set -e
  lab=$(mktemp -d)
  git clone --single-branch --branch codex/cryptotokenkit https://github.com/olegman/nailed.git "$lab/nailed"
  cd "$lab/nailed/CryptoTokenKit"
  profile=$(bash make-profile.sh)
  open -R "$profile"
  open NailedLab.xcodeproj
)
```

3. В Xcode нажми синий значок NailedLab слева. Для **обеих** целей в TARGETS
   (NailedLab и NailedLabToken) открой Signing & Capabilities, оставь Automatically
   manage signing и выбери одну и ту же Personal Team. Не добавляй Keychain Sharing.
   Если Apple сообщает, что Bundle Identifier занят, поменяй только общий префикс
   в обоих Bundle Identifier, сохранив суффикс .Token у расширения. Внутренний
   идентификатор класса в Token.plist и Identity.swift оставь без изменений.
4. Выбери схему **NailedLab**, устройство **My Mac** и нажми ⌘R.
   В случае ошибки подписи сохрани её точный текст и название цели. Доступность
   именно этого расширения для Personal Team ещё не подтверждена.
5. В окне нажми **Check registration**. Ожидается **Driver found**.
   Если видишь driverUnavailable, закрой и заново запусти приложение, проверь
   разрешение расширения в настройках macOS и выполни в Terminal
   `pluginkit -m -A -D -p com.apple.ctk-tokens | grep -i NailedLab`.
   Если драйвер не обнаружен, дальше пока не переходи.
6. Введи новый одноразовый PIN от 8 символов и нажми **Create test token**.
   Запомни его до конца теста. Приложение создаёт отдельный P-256 ключ, проверяет
   подпись после восстановления и публикует самоподписанный сертификат на 7 дней.
   Ожидается **NailedLab registered**. Повторная регистрация не заменит ключ.
7. На домашнем Mac запусти именно OpenVPN Connect 3.9.2 (6318) для Apple Silicon.
   Если его ещё нет, используй официальный подписанный пакет этой версии.
   Разреши Network Extension, если macOS запросит. Импортируй NailedLab.ovpn
   из открытого Finder через Upload File. Автоподключение оставь выключенным.
8. Открой редактирование тестового профиля → Certificate and Key → Assign →
   Hardware Tokens. Если нужно, включи Require External Certificate.
   Название токена может быть системным. Выбери его и ищи сертификат NailedLab.
   Если требуется PIN, используй только тестовый. Проверь, сохраняется ли
   привязка после Confirm → Save и повторного открытия профиля.
   **Не нажимай Connect** — в профиле только loopback и одноразовый CA, сервера нет.
9. Для проверки TLS сначала выполни раздел ниже. Затем удали тестовый профиль в OpenVPN, затем нажми **Remove test token** → Remove
   в NailedLab и проверь **Check registration**. Удали временный файл профиля.
   Закрытие окна само по себе не снимает регистрацию.

## Локальная проверка подписи через OpenVPN Connect

На домашнем Mac с зарегистрированным NailedLab запусти обновлённое приложение
и нажми Check registration. Скопируй только отпечаток Client SHA-256 целиком.
В каталоге CryptoTokenKit выполни `bash tls-lab.sh`. Нужен OpenVPN CLI 2.6+
(при наличии Homebrew его можно установить через `brew install openvpn`).
Вставь отпечаток в Terminal. PIN в Terminal не вводи.

Сервер слушает только 127.0.0.1:49171, сверяет отпечаток клиента и работает
без туннеля. Импортируй новый NailedLab-TLS.ovpn из Finder, назначь ему
Hardware Tokens → NailedLab и нажми Connect. В запросе PIN используй только
тестовый PIN. Признак успеха в терминале сервера — Peer Connection Initiated
после проверки клиента. Одного VERIFY OK недостаточно. Клиент может зависнуть
в ожидании настроек сети, которые сервер не выдаёт.

Отключи тестовый профиль, останови сервер через Ctrl+C и удали NailedLab-TLS
из Connect. Временные файлы удаляются при выходе скрипта. При повторном запуске
импортируй свежий профиль, так как серверный CA создаётся заново.

## Эксперимент с Touch ID

Останови прошлую проверку через Ctrl+C, оставь PIN-токен зарегистрированным.
В обновлённом NailedLab выбери Touch ID → Create test token. При создании
сертификата и проверке подписи возможны два запроса Touch ID. Скопируй
SHA-256 именно для NailedLab-TouchID. Запусти из CryptoTokenKit
`bash tls-lab.sh --touch-id` и вставь отпечаток сертификата.

Импортируй NailedLab-TouchID.ovpn, назначь сертификат NailedLab-TouchID
и нажми Connect. Если клиент требует PIN, нажми Cancel. Проверь, появился ли
системный запрос Touch ID именно при подключении и есть ли на сервере
`[NailedLab-TouchID] Peer Connection Initiated`. Отключись после первой попытки
и останови сервер. Для удаления только нового токена выбери Touch ID →
Remove test token и проверь имя в диалоге.

Для каждого запроса подписи используется новый контекст. Защиту обеспечивает
biometryCurrentSet в Secure Enclave. Изменение набора отпечатков может сделать
тестовый ключ недоступным. Показ системного диалога из расширения и поведение
клиента проверяются на реальном Mac.

## Touch ID для существующего тестового PIN

Только на домашнем Mac. Для обоих targets нужна подпись одной команды с общей
группой Keychain из Lab.entitlements. Если Xcode не выдаёт профиль, остановись
и проверь ошибку Signing. Не меняй Team и не отзывай сертификаты.

1. Запусти обновлённый NailedLab. В режиме PIN нажми Check registration,
   сохрани для сравнения SHA-256 сертификата NailedLab. Не создавай новый токен.
2. Введи прежний тестовый PIN в NailedLab и нажми Save lab PIN with Touch ID.
   После пробной подписи приложение добавит локальную запись в Keychain,
   защищённую текущим набором отпечатков. Если запись уже есть, она не заменяется.
   Сверь SHA-256. Ключ и сертификат остаются прежними.
3. Выполни `bash tls-lab.sh` из CryptoTokenKit без флагов с этим SHA-256.
   Импортируй свежий профиль под свободным именем, назначь сертификат NailedLab
   (без суффикса TouchID). При Connect проверь запрос Touch ID и строку
   `[NailedLab] Peer Connection Initiated`. Если запрошен PIN, отмени запрос.
4. Для проверки отмены отклони Touch ID при следующей попытке. В этой попытке
   не должно быть новой успешной аутентификации. Отключи клиент и останови сервер.
5. В режиме PIN нажми Forget saved PIN. Повтори проверку со свежим профилем,
   убедись, что вернулся запрос PIN. Не удаляй токен для очистки записи.

## Scope and checks

The standalone project does not build or start the original nailed app. No PKCS#11
socket, production credentials or imported private keys.
CTK configuration contains a device-bound Secure Enclave representation protected
by an application password or the current biometric set. Only the optional saved lab PIN uses a dedicated shared keychain group. The extension discards its authentication context after
one signing attempt. Registration does not prove a third-party client can sign.

From this directory, `bash build.sh` builds unsigned-for-distribution bundles only.
`bash test.sh` tests the certificate profile, digest handling and CTK item creation
with ephemeral software keys. Neither script runs the app or registers a token.
A real OpenVPN handshake requires an independent test server and client trust setup.
