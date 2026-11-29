# 🛡️ localauditor — IoT Local Network Security Auditor

Модульный инструмент оборонительного аудита сетевой безопасности устройств умного дома (IoT) в локальной сети для учебных проектов по кибербезопасности и практик Hardening / Defensive Security.

Совместим с **Windows 11** и **Debian-based Linux дистрибутивами (Kali Linux, Ubuntu, Debian)**. Устанавливается глобально через **pipx**, поэтому команда `localauditor` доступна из любого каталога.

---

## 1. Цель и строгие рамки безопасности (Strict Constraints)

Программа разработана в строгом соответствии с концепцией оборонительной безопасности (Defensive Security):

* **Ограничение области (RFC 1918 + Loopback):** Разрешено сканирование **только** адресов локальной сети:
  * `10.0.0.0/8`
  * `172.16.0.0/12`
  * `192.168.0.0/16`
  * `127.0.0.0/8` (Loopback)
  * При попытке указать публичный IP-адрес или доменное имя (FQDN) запрос немедленно отклоняется с понятным сообщением.
* **Исключительно неинтрузивный анализ:** в программе **отсутствуют** эксплойты, подбор паролей (брутфорс), DoS-проверки и фаззинг. Анализ строится на пассивном обнаружении, сборе баннеров сервисов, проверке TLS/HTTP-заголовков и сопоставлении с базой знаний уязвимостей.

---

## 2. Архитектура проекта

```text
iot_auditor/
├── iot_auditor/              # Python-пакет (устанавливается через pip/pipx)
│   ├── __init__.py
│   ├── __main__.py           # python -m iot_auditor
│   ├── analyzer.py           # анализ портов, TLS, HTTP, NVD CVE
│   ├── cli.py                # команда localauditor + флаг --web
│   ├── discovery.py          # ARP + mDNS + OUI, парсеры Windows/Linux
│   ├── models.py             # модели Pydantic v2
│   ├── remediation.py        # рекомендации по защите
│   ├── reporter.py           # вывод в терминал, JSON и HTML
│   ├── resources.py          # поиск bundled data/templates
│   ├── scanner.py            # Nmap + AsyncIO fallback
│   ├── validator.py          # проверка RFC 1918 / Loopback
│   ├── web_app.py            # Streamlit-дашборд
│   ├── data/
│   │   ├── ports.json          # профили TCP и UDP со ссылками на источники
│   │   ├── device_vendors.json # IEEE OUI и признаки mDNS
│   │   ├── knowledge_base.json # риски портов, сигнатуры и диапазоны версий CVE
│   │   └── remediations.json   # рекомендации по защите
│   └── templates/
│       └── report_template.html
├── tests/                    # pytest
├── LICENSE                   # MIT
├── pyproject.toml
├── MANIFEST.in
├── requirements.txt
└── README.md
```

`data/` и `templates/` находятся **внутри пакета** и объявлены как package data. Благодаря этому они доступны после `pipx install`, а не только при запуске из исходников.

---

## 3. Установка

### 3.1. Установка прямо из GitHub

Самый быстрый способ — установить пакет напрямую из публичного репозитория, без клонирования:

```powershell
pipx install git+https://github.com/Mirmeks-dev/IOT-Auditor.git
localauditor --version
```

Если нужен исходный код для разработки:

```powershell
git clone https://github.com/Mirmeks-dev/IOT-Auditor.git
cd IOT-Auditor
pipx install .
```

Обновление установленной версии:

```powershell
pipx reinstall localauditor
```

### 3.2. Windows 11 (pipx)

1. Установите **Python 3.11+** (проверка: `py --version`).
2. Установите `pipx` и добавьте его в PATH:
```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```
3. **Откройте новый терминал** (чтобы применился обновлённый PATH) и установите программу из корня проекта:
```powershell
cd "C:\путь\к\iot_auditor"
pipx install .
localauditor --version
```

Если команда `pipx` всё ещё не найдена, используйте `py -m pipx ...` или проверьте, что каталог скриптов Python добавлен в PATH (обычно `%APPDATA%\Python\Python3xx\Scripts`).

**Опционально, для расширенных возможностей:**

* **Npcap** — для ARP-сканирования через Scapy: [npcap.com](https://npcap.com/#download) (при установке включите *"Install Npcap in WinPcap API-compatible Mode"*). Без Npcap программа использует системную таблицу `arp -a` и mDNS.
* **Nmap** — для расширенного определения сервисов: [nmap.org](https://nmap.org/download.html), добавьте каталог Nmap в `PATH`. Без Nmap используется встроенный AsyncIO-сканер.

### 3.3. Kali Linux / Ubuntu / Debian (pipx)

```bash
sudo apt update
sudo apt install -y pipx python3-venv nmap libpcap-dev
pipx ensurepath
```

Откройте новый терминал и установите программу из корня проекта:
```bash
cd /путь/к/iot_auditor
pipx install .
localauditor --version
```

Если `pipx` не найден, используйте `python3 -m pipx ...`. Пакеты `nmap` и `libpcap-dev` опциональны, но рекомендуются для полной функциональности; без них работают AsyncIO-сканер и системная таблица ARP.

### 3.4. Обновление и удаление

```bash
pipx reinstall localauditor   # переустановить после изменения исходников
pipx uninstall localauditor   # удалить программу
```

`pipx` создаёт изолированное окружение и не конфликтует с системным Python. Папку проекта после установки можно перемещать — глобальная команда продолжит работать.

### 3.5. Установка для разработки (по желанию)

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1
# Linux:   source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
pytest -v tests/
```

---

## 4. Использование CLI (`localauditor`)

После установки команда доступна из любого каталога.

```bash
localauditor --help
localauditor --version
```

### 1. Поиск устройств в локальной сети (`discover`)

Обнаруживает активные устройства, определяет MAC-адреса и ищет производителя в локальном справочнике из 45 групп IEEE OUI. В него входят Aqara, Arlo, AXIS, Blink, Dahua, Ecobee, Hikvision, Nanoleaf, Reolink, Ring, Roku, Shelly, Sonos и Wyze. Программа также показывает службы mDNS, включая HomeKit, Matter, Google Cast и ESPHome. MAC-префикс указывает на зарегистрировавшую его организацию, которой может быть производитель сетевого модуля. Название из mDNS и имени узла помечается как сетевой признак.

```bash
localauditor discover --network 192.168.1.0/24
```

* `--network`, `-n` — подсеть в формате CIDR (по умолчанию `192.168.1.0/24`);
* `--timeout`, `-t` — таймаут обнаружения в секундах (по умолчанию `3.0`).

### 2. Аудит безопасности устройства (`audit`)

Проводит неинтрузивный аудит портов умного дома, собирает баннеры, инспектирует TLS и HTTP-заголовки, рассчитывает Risk Score и выдаёт рекомендации:

```bash
localauditor audit 192.168.1.50
```

Профиль по умолчанию содержит 51 TCP-порт. Он охватывает сетевые папки и принтеры, удалённое администрирование, камеры, брокеры, хабы и панели управления. Номера портов можно задать через `--ports 443,8123,8581`. Для проверки отдельного профиля из 18 UDP-портов добавьте `--udp` или включите соответствующую опцию в веб-интерфейсе. Нужен Nmap с правами на UDP-сканирование. В отчёт попадают UDP-порты, которые Nmap обозначил как открытые. Отсутствие порта в отчёте может означать, что служба не ответила.

```bash
localauditor audit 192.168.1.50 --udp
```

Порт даёт подсказку о возможной службе и её настройках. Локальная проверка CVE сравнивает обнаруженный продукт и версию с диапазонами из бюллетеней. Для совпадений проверьте платформу и исправления в прошивке.

Дополнительные копии HTML и JSON по указанным путям:
```bash
localauditor audit 192.168.1.50 --html report.html --json report.json
```

Опциональный онлайн-поиск публичных CVE через NIST NVD:
```bash
localauditor audit 192.168.1.50 --cve
localauditor audit 192.168.1.50 --cve --nvd-key "ВАШ_NVD_API_KEY"
```

Принудительный запуск встроенного AsyncIO-сканера (без Nmap):
```bash
localauditor audit 192.168.1.50 --force-async
```

Запуск через Python в окружении, куда установлен пакет (например, в dev-venv):
```bash
python -m iot_auditor --help
```

### 3. Каталоги и результаты

CLI и веб-интерфейс автоматически сохраняют каждый аудит в HTML и JSON в `iot_auditor/data/reports/audit/`. Результаты поиска устройств сохраняются в JSON в `iot_auditor/data/reports/discovery/`, а кэш поиска производителей находится в `iot_auditor/data/cache/`.

При запуске из исходников используется `iot_auditor/data/` внутри проекта. После установки через pip или pipx файлы по умолчанию записываются в `%LOCALAPPDATA%\iot_auditor\data` на Windows и в `${XDG_DATA_HOME:-~/.local/share}/iot_auditor/data` на Linux. Переменная среды `IOT_AUDITOR_DATA_DIR` задаёт другой каталог для отчётов и кэша. Исходные справочники входят в пакет.

---

## 5. Графический веб-интерфейс (Streamlit)

Запуск дашборда одной командой:

```bash
localauditor --web
```

По умолчанию интерфейс доступен только локально: `http://127.0.0.1:8501`.

### Параметры

```bash
localauditor --web --web-port 8502
localauditor --web --web-host 127.0.0.1 --web-port 8501
localauditor --web --web-headless          # не открывать браузер (сервер/Kali без графики)
```

* `--web` — запустить Streamlit-дашборд;
* `--web-host` — адрес прослушивания (по умолчанию `127.0.0.1`);
* `--web-port` — порт (по умолчанию `8501`);
* `--web-headless` — не открывать браузер автоматически.

В дашборде можно:
* в один клик запускать аудит любого адреса в RFC 1918;
* просматривать карточки обнаруженных рисков и бейджи уязвимостей;
* изучать пошаговый чеклист устранения угроз;
* скачивать автономный HTML-отчёт.

> ⚠️ **Безопасность:** у дашборда нет аутентификации. Не используйте `--web-host 0.0.0.0` в недоверенной сети. Для Kali без графической оболочки используйте `--web-headless` и подключайтесь к `127.0.0.1:8501` через SSH-туннель.

---

## 6. Кроссплатформенность: Windows 11 и Linux

| Компонент | Windows 11 | Kali / Ubuntu / Debian |
|---|---|---|
| ARP-обнаружение | Scapy (Npcap) → `arp -a` | Scapy → `/proc/net/arp` → `ip neigh` |
| mDNS | `zeroconf` | `zeroconf` |
| Сканирование портов | Nmap (если установлен) → AsyncIO | Nmap (если установлен) → AsyncIO |
| Веб-интерфейс | `localauditor --web` | `localauditor --web` / `--web-headless` |
| Пути и временные файлы | `pathlib`, `tempfile` | `pathlib`, `tempfile` |

Парсер `arp -a` корректно работает с английской и русской локалью Windows: тип записи (`dynamic` / `динамический`) не используется для фильтрации. На Linux `/proc/net/arp` и `ip neigh` читаются без внешних зависимостей.

Если Scapy не может открыть raw-сокет (нет Npcap на Windows или прав на Linux), программа автоматически переходит на системную ARP-таблицу и mDNS, поэтому базовое обнаружение работает и без административных прав. Nmap в режиме `-sT` также не требует root.

---

## 7. Запуск тестов (`pytest`)

```bash
pytest -v tests/
```

51 тест проверяет:
* строгую фильтрацию недопустимых внешних IP, подсетей и доменов;
* работу AsyncIO-сканера и захвата баннеров;
* сопоставление портов и сервисов с `knowledge_base.json`;
* расчёт индекса риска (Risk Score);
* формирование рекомендаций по защите;
* загрузку bundled-ресурсов после установки;
* парсеры ARP для Windows (EN/RU) и Linux;
* наличие и запуск флага `--web`.

---

## 8. Лицензия и правила ответственного использования

Проект распространяется под лицензией **MIT** — см. файл [LICENSE](LICENSE). Вы можете использовать, изменять и распространять код при сохранении текста лицензии и уведомления об авторских правах.

Программа создана исключительно в образовательных целях для повышения защищённости домашних сетей и обучения специалистов по информационной безопасности. Аудит разрешён только в собственных авторизованных сетях.
