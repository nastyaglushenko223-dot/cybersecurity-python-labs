# Лабораторна робота №2 — Консольні утиліти для задач кібербезпеки

- **Студентка:** Глущенко Анастасія Вікторівна, група КБ-209
- **Варіант 2:** Детектор цілісності файлів та каталогів
  (File Integrity Monitor, FIM)

Дані студента беруться з `shared/student.py` (`VARIANT_NUMBER = 2`),
тому типові шляхи утиліти автоматично вказують на `data/data_v02/`.

## Встановлення

Усі команди виконуються **з кореня репозиторію** в активованому
віртуальному середовищі з ЛР №1:

```bash
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt   # ruff
```

Сторонні бібліотеки не потрібні: лише стандартна бібліотека Python 3.10+.

## Структура файлів

```
labs/lab02/
├── __init__.py
├── main.py            # команди demo та analyze
├── task1.py           # Завдання 1: User, Admin, Session, AuditLog, UserAccount
├── task2.py           # Завдання 2: File Integrity Monitor
├── README.md
└── data/
    ├── fim_audit.log          # журнал аудиту (створюється під час запуску)
    └── data_v02/              # вхідні дані варіанта 2 з lab2_data.zip
        ├── baseline.json      # еталонні SHA-256 (5 записів)
        └── monitored/         # каталог, що перевіряється
            ├── README.txt
            ├── config/
            │   ├── app.conf
            │   └── firewall.conf
            ├── new/
            │   └── agent.conf
            └── scripts/
                └── backup.sh
```

Формат запису в `baseline.json`:

```json
{
  "path": "config/app.conf",
  "sha256": "1f617b87...c08d53",
  "size": 47,
  "modified": "2026-09-20T12:00:00"
}
```

`path` — шлях відносно каталогу `--dir` у форматі POSIX.
Файл `.gitattributes` вимикає перетворення кінців рядків для
`labs/lab02/data/`, щоб на Windows не змінилися SHA-256 тестових файлів.

## Завдання 1 — demo

```bash
python -m labs.lab02.main demo
```

Показує: успішний і невдалий вхід, зміну email із валідацією,
`account["key"]` (`__getitem__` / `__setitem__`), права адміністратора,
завершення сеансу за таймаутом (900 с), вихід і записи `AuditLog`.

- **Наслідування (Is-A):** `Admin(User)` додає `permissions`.
- **Композиція (Has-A):** `UserAccount` містить `User`, `Session`,
  `AuditLog`.
- **@dataclass:** `Session` та незмінний (`frozen=True`) запис
  аудиту `AuditEntry`.
- Паролі: `hashlib.pbkdf2_hmac("sha256", ...)`, 600 000 ітерацій,
  випадкова 16-байтна сіль `os.urandom`, порівняння
  `hmac.compare_digest`. Час — UTC (`datetime.now(timezone.utc)`).

## Завдання 2 — FIM (analyze)

Утиліту можна запускати двома рівнозначними способами:

```bash
python -m labs.lab02.main analyze --mode check
python -m labs.lab02.task2 --mode check
```

### Приклади на даних варіанта

```bash
# Перевірка цілісності monitored/ відносно наданого baseline.json
python -m labs.lab02.main analyze --mode check \
    --dir labs/lab02/data/data_v02/monitored \
    --baseline labs/lab02/data/data_v02/baseline.json \
    --log-file labs/lab02/data/fim_audit.log

# Створення нового еталону поточного стану (наданий baseline.json
# не перезаписується)
python -m labs.lab02.main analyze --mode generate \
    --baseline labs/lab02/data/baseline_current.json

# Повторна перевірка відносно щойно створеного еталону -> змін немає
python -m labs.lab02.main analyze --mode check \
    --baseline labs/lab02/data/baseline_current.json
```

У PowerShell замініть `\` в кінці рядка на `` ` `` або пишіть команду
одним рядком.

Результат `check` на даних `data_v02`:

```
=== File Integrity Inspection Summary ===
Total monitored files : 6
Unchanged files       : 2
Modified files        : 2
Created files         : 1
Deleted files         : 1

=== Detected Anomalies ===
[MODIFIED] .../monitored/config/app.conf
[MODIFIED] .../monitored/scripts/backup.sh
[CREATED]  .../monitored/new/agent.conf (Size: 25 B)
[DELETED]  .../monitored/obsolete.txt
[WARNING] Security alerts detected! Check audit log at labs/lab02/data/fim_audit.log
```

Пояснення аномалій:

| Файл | Подія | Що сталося |
|------|-------|------------|
| `config/app.conf` | MODIFIED | вміст змінено (47 → 48 Б): `log_level=DEBUG` у production |
| `scripts/backup.sh` | MODIFIED | скрипт змінено (28 → 44 Б) |
| `new/agent.conf` | CREATED | новий файл, якого немає в еталоні |
| `obsolete.txt` | DELETED | файл є в еталоні, але зник з каталогу |
| `README.txt`, `config/firewall.conf` | — | без змін |

### Параметри CLI

| Параметр | Обов'язковий | Типове значення | Опис |
|----------|--------------|-----------------|------|
| `--mode {generate,check}` | так | — | `generate` — створити baseline, `check` — перевірити |
| `--dir DIR` | ні | `labs/lab02/data/data_v02/monitored` | каталог для рекурсивного сканування |
| `--baseline PATH` | ні | `labs/lab02/data/data_v02/baseline.json` | еталонний JSON-файл |
| `--log-file PATH` | ні | `labs/lab02/data/fim_audit.log` | журнал аудиту |
| `--force` | ні | вимкнено | дозволити перезапис наявного baseline у `generate` |

Тривожні події (`MODIFIED`, `CREATED`, `DELETED`, `UNREADABLE`)
записуються у `--log-file` через `logging.warning`. Файли baseline і
журналу, якщо лежать усередині `--dir`, не скануються.
Символічні посилання пропускаються.

### Коди завершення та поведінка при помилках

| Код | Ситуація |
|-----|----------|
| `0` | `generate` успішний або `check` не виявив змін |
| `1` | `check` виявив аномалії |
| `2` | помилка вхідних даних (повідомлення `[ERROR] ...`) |

- Каталог `--dir` не існує або не є каталогом → `[ERROR]`, код 2.
- `baseline.json` не знайдено, пошкоджений JSON, не масив або запис без
  полів `path`/`sha256`/`size`/`modified` → `[ERROR]`, код 2.
- `generate` на наявний baseline без `--force` → `[ERROR]`, код 2
  (захист еталону від випадкового перезапису).
- Лог-файл неможливо відкрити (немає прав, це каталог) → `[ERROR]`, код 2.
- Окремий файл неможливо прочитати → `[ERROR]` у лог, файл
  позначається `UNREADABLE`, сканування триває.
- Немає `--mode` або неприпустиме значення → повідомлення `argparse`,
  код 2.

## Перевірка коду

```bash
ruff check .
ruff format --check .
```

Налаштування Ruff спільні для всього репозиторію (`pyproject.toml`).
