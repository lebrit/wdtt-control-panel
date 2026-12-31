# Необязательная телеметрия и состояние маршрутов

## Границы

Модули `wdtt_panel.telemetry` и `wdtt_panel.telemetry_agent` — отдельный **read-only** канал наблюдения. Они не требуют root, не используют root-helper, SSH, Xray API, shell-команды, DNS, HTTP-запросы или сетевые подключения. Не меняют WDTT, системные службы, маршруты, 3x-ui, firewall, sysctl, nginx, WARP или профили клиентов. Не хранят учётные данные, URL подключения, пользовательский трафик, домены посещения или IP клиентов.

Это не новый маршрутизатор и не установщик WARP. Настройки и управление маршрутизацией относятся к отдельному managed-режиму; attach-only по-прежнему не меняет чужую инфраструктуру. WARP здесь лишь допустимый тип выхода. Поддержка наблюдения не означает, что соответствующий агент запущен или здоров.

## Контракт Web / Android

Вызов со стороны авторизованного backend:

```python
from wdtt_panel.telemetry import read_telemetry

result = read_telemetry(operator_config.get("telemetry"))
```

`operator_config` — только уже проверенная локальная конфигурация сервиса, не JSON запроса пользователя. По умолчанию выключено, файл даже не читается. В attached-режиме реализованы авторизованные GET `/api/attached/telemetry` и `/api/v1/attached/telemetry` с no-store. POST недоступен. Секции без opt-in сохраняют прежние overview/capabilities и условную схему, а новый endpoint возвращает disabled. Публичный GET info при opt-in сообщает только имя доступного endpoint, не читает файл и не раскрывает наблюдения или имена маршрутов. Не передавать публично путь файла/UID, не позволять выбирать файл или URL через Web/API, не создавать POST для этого канала. Не возвращать сырой snapshot.

В авторизованном attached/overview при opt-in появляется дополнительное поле `telemetry` с полным результатом; attached/capabilities содержит сводку без названий выходов/маршрутов. Старые поля не заменяются новым форматом: host_metrics и флаги host/metrics_available появляются только при свежих фактических scope=host наблюдениях (не agent_environment); tunnel_health остаётся null, route_health и relay_health остаются false, так как наблюдения не доказывают здоровье туннеля. Для прежних Android-клиентов без поддержки telemetry это совместимое опциональное расширение. UI отдельно показывает статус и время снимка, CPU/RAM/диск и наблюдения выходов/селектора; если native admin недоступен, локальная телеметрия может продолжить обновляться без native запросов.

Результат всегда schema_version=1, mode=read_only, system_actions=false:

- `snapshot_state`: disabled / unavailable / invalid / stale / fresh. Последние два означают валидный документ, а не здоровье сервера. `generated_at` — Unix timestamp, UTC, или null. `evaluated_at` — время оценки на сервере; `valid_until` — срок доверия к снимку. Каждый host/egress/route также имеет свой `valid_until`, не позднее срока снимка; граница срока означает stale. Свежий документ может содержать неизвестные показатели.
- `capabilities` содержит `host_metrics`, `connector_health`, `egress_health`, `route_selection` с независимыми `supported` (включено/настроено) и `state` (known / partial / unknown / stale). Не переносить supported в UI как «работает».
- `host`: `state, observed_at, valid_until, source, scope, cpu_percent, memory, disk, disk_label`. Поля memory/disk — `{total_bytes,used_bytes}` либо null. `scope=agent_environment` означает среду, где запущен агент, не подтверждённый физический хост. `scope=host` допустим только если агент действительно запускается с видимостью счётчиков хоста. Диск — конкретный том, не сумма дисков. CPU — доля занятых тактов за интервал измерения, не накопление.
- `egresses[]`: фиксированные operator-config `id, name, kind, probe_scope`; наблюдения `state, health, observed_at, valid_until, latency_ms, reason_code, source`. `probe_scope=connector` означает проверку доступности соединителя, не выхода в интернет, страны IP или маршрута. `probe_scope=egress` разрешён только источнику, действительно проверившему нужный выход. `health=up/down/unknown`; latency_ms допустима только при up, отсутствие задержки = null. Ошибка — только код из фиксированного enum, не текст из чужого сервиса.
- `routes[]`: `id,name,egress_order,state,selected_egress_id,fallback_state,observed_at,valid_until,reason_code,source`. `primary/fallback` определяется фактическим подтверждённым выбором селектора относительно заданного порядка, а не состоянием probes. `no_egress` только если селектор **явно** сообщил no_healthy_egress. Независимые состояния выбора и здоровья показывать раздельно: выбранный резерв может иметь устаревшую диагностику. При manual не подписывать «автоматически переключился».
- null/unknown/stale показывать «нет подтверждённых данных», не ноль, не зелёный статус и не активную линию на графике. Реальный ноль CPU/latency/bytes отличается от null. Для stale можно показывать время наблюдения, но не старое значение как актуальное. Браузер отсчитывает deadline по evaluated_at + консервативному elapsed с начала HTTP-запроса (monotonic и wall clock для скрытой страницы, с запасом на округление секунд), очищает отдельно истёкшие наблюдения прямо в срок, не ждёт очередного poll. При возврате на видимую страницу проверяет deadline до нового запроса. Исторический график вне контракта.

Идентификаторы ограничены 48 символами, названия 64 символами, максимум 64 выходов и 64 маршрутов; только настроенные идентификаторы. Нет произвольных полей, динамических URL или прямого проброса внешнего ответа. ID/name/disk_label — нейтральные operator labels без точек, URL-разделителей и IP/domain-like текста; disk_label берётся только из конфигурации, несовпадающий label producer отклоняется.

## Операторская конфигурация

Например, локальная секция панели (демонстрационные имена, не реальная конфигурация):

```json
{
  "enabled": true,
  "snapshot_path": "/run/wdtt-telemetry/snapshot.json",
  "expected_uid": 1001,
  "max_age_seconds": 120,
  "host_metrics": true,
  "disk_label": "Системный том",
  "egresses": [
    {"id": "main", "name": "Основной выход", "kind": "hysteria2", "probe_scope": "egress"},
    {"id": "secondary", "name": "Резерв", "kind": "wireguard", "probe_scope": "egress"},
    {"id": "warp-check", "name": "WARP connector", "kind": "warp", "probe_scope": "connector"}
  ],
  "routes": [
    {"id": "standard", "name": "Основной маршрут", "egress_order": ["main", "secondary"]}
  ]
}
```

UID в примере условный: на POSIX обязательно установить фактический UID доверенного производителя результата. В Windows POSIX UID/mode не проверяются; защита через ACL, доверенный локальный каталог. Допустимые kind: direct, vless, hysteria2, wireguard, warp, shadowsocks, socks, http, custom. Порядок задаётся внешним управляемым режимом/оператором и **не применяется** этим модулем.

Разместить snapshot в защищённом локальном каталоге, который пишет только агент/привилегия отдельного пользователя, Web имеет лишь чтение (например 0640 файл, setgid-каталог с подходящей группой). Защитить также родительский каталог/путь и operator config от записи Web и клиентов. Не давать агенту права на конфигурацию Xray, 3x-ui, nginx, units, qWDTT secrets. Отдельный пользователь, без CAP_NET_ADMIN/Network capabilities. На POSIX модуль проходит канонический путь по дескрипторам с O_DIRECTORY/O_NOFOLLOW от корня: все предки — root или доверенного UID, ни один не допускает group/other write, последний каталог приватный 0700/0750; shared /tmp и symlink-предки отклоняются. Сам файл regular, точный trusted UID, без group/other write; FIFO не блокирует чтение. В Windows UNC/share и device namespace запрещены (включая смешанные разделители), remote drive отклоняется. Каждый предок открывается локальным native handle с OPEN_REPARSE_POINT; junction/reparse отклоняется до спуска, дескрипторы держатся до чтения с запретом write/delete sharing, проверяется канонический открытый путь. Использовать защищённый локальный ACL-каталог. Размер ≤128 KiB, строгий UTF-8/JSON, дубликаты ключей и NaN отклоняются. Это защита в глубину, а не замена ACL или supervisor.

## Производитель

Необязательный локальный однократный сбор:

```
python3 -m wdtt_panel.telemetry_agent --config /etc/wdtt-telemetry/agent.json
```

Сам agent.json на POSIX читается только из защищённого каталога, с проверкой ожидаемого UID (по умолчанию root; `--config-owner-uid` явно фиксирует иной доверенный UID). Этот config содержит `telemetry` (секция выше) плюс допустимые поля:

- scope: agent_environment (default) либо host, если проверено реальное окружение;
- disk_path: абсолютный локальный путь существующего тома; disk_label: только заранее указанное `telemetry.disk_label` (внешний аргумент агента, если оставлен, обязан совпадать). Пути не возвращаются UI;
- cpu_sample_seconds: 0.05..1 (по умолчанию 0.2 секунды), CPU delta из Linux /proc/stat. MemTotal и MemAvailable из /proc/meminfo; если отсутствуют — null. Production producer CLI поддерживает только POSIX/Linux, Windows CLI явно отказывается до чтения config и записи. Windows native защищённый потребитель совместим; внутренние unit helpers на Windows используются только синтетическими локальными fixtures (никакого публичного CLI переключателя).
- route_status_path: отдельный, явно настроенный абсолютный путь к локальному экспорту supervised health checks/selector (не тот же файл, что output). На POSIX при route_status_path обязательно указать route_status_uid источника и защищённый каталог; на Windows ACL локального источника должен быть проверен оператором. Ни URL, ни произвольной команды для проверки не существует.

Тело входного status-файла (fixture, числа не текущие):

```json
{
  "schema_version": 1,
  "generated_at": 1800000000,
  "egresses": [
    {"id": "main", "source": "supervised_probe", "probe_scope": "egress", "observed_at": 1799999998, "health": "down", "reason_code": "timeout"},
    {"id": "secondary", "source": "supervised_probe", "probe_scope": "egress", "observed_at": 1799999997, "health": "up", "latency_ms": 47.8}
  ],
  "routes": [
    {"id": "standard", "source": "supervised_selector", "observed_at": 1799999996, "selected_egress_id": "secondary", "reason_code": "health_failover"}
  ]
}
```

Реальный producer обязан проверять каждый заданный контрольный выход своим изолированным каналом (например существующий managed route health supervisor), только фиксированным администрацией тестом, с ограниченными частотой, timeout и параллельностью. Не использовать DNS/HTTP-запросы пользователей, их посещения, сторонние произвольные адреса или credentials. Агент Web не исполняет сетевые проверки: принимает только строго типизированное наблюдение. Если отдельный producer не настроен, диагноз выхода или выбор резервного маршрута **неизвестны**. Простой TCP connect к loopback, даже если доступен, относится исключительно к connector и не доказывает здоровье egress.

Collector пишет новый snapshot атомарно с fsync/replace, не создаёт системные каталоги и не изменяет конфигурацию. При stale/invalid route-status файл игнорируется, host остаётся отдельно проверяемым; оригинальные observation timestamps сохраняются, а не заменяются моментом коллекции. Лог CLI содержит только факт записи и число наблюдений.

Период (например 30 секунд), directory permissions, service user и публикация статуса принадлежат отдельному installer/managed agent. Не запускать настоящий producer/таймер на нашем VPS без отдельного разрешения.

## Тестирование

```
python3 -B -m unittest discover -s tests -p 'test_telemetry*.py' -v
```

Локальные unit/mock проверки изолируют сетевые и subprocess calls, проверяют данные/age, корректность CPU delta и RAM, атомарность, запрет URL/секретных полей/дубликатов, symlink, отсутствие выдуманной маршрутизации, сохранение исходных timestamps. POSIX проверки UID/mode/FIFO требуют Linux, размещать тестовые fixtures в приватном домашнем каталоге, не shared /tmp. Отдельно проверить supervisor, реальную egress пробу и production route selection после разрешения. Модуль не доказывает работоспособность конкретного VPS.

Локальный browser smoke использует настоящий WSGI auth и синтетический native boundary, не VPS: `node tests/telemetry_browser.cjs`. Требуются локальный playwright/playwright-core и Chromium; при отсутствии bundled браузера задать WDTT_BROWSER_PATH и WDTT_PLAYWRIGHT_MODULE на локальные пути. Проверяются stock UI, 1440/390/360, измеренные значения, stale/null, независимое обновление при native auth failure, истечение отдельных наблюдений за 5 секунд без сетевого опроса и отсутствие мутаций/внешних запросов.
\nДополнительный Windows тест настоящего локального junction: установите WDTT_WINDOWS_JUNCTION_TEST=1 и запустите test_telemetry.py. Фикстура создаёт только временный локальный junction и удаляет сам link без рекурсии. В обычной suite тест opt-in (не требует cmd).\n
