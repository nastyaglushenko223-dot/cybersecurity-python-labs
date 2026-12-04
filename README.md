# cybersecurity-python-labs

Лабораторні роботи з Python у контексті кібербезпеки.

- **Студентка:** Глущенко Анастасія Вікторівна
- **Група:** КБ-209
- **Варіант:** 2

## Лабораторна робота №1 — Python, Git та PEP-8

| Файл | Зміст |
|------|-------|
| `shared/student.py` | Дані студента (ПІБ, група, варіант) |
| `labs/lab01/task1.py` | Аналізатор надійності паролів |
| `labs/lab01/task2.py` | Багаторівнева система контролю доступу |
| `labs/lab01/task3.py` | Хешування `sha3_224`, CSV-база, JSON-логування |
| `labs/lab01/main.py` | Демонстрація всіх трьох завдань |

Файли `labs/lab01/data/users.csv` та `labs/lab01/data/log.json`
створюються під час запуску й не потрапляють у репозиторій
(див. `.gitignore`).

## Лабораторна робота №2 — Консольні утиліти (варіант 2: FIM)

Детальна інструкція: [`labs/lab02/README.md`](labs/lab02/README.md).

```bash
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --mode check
```

## Запуск

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python labs/lab01/main.py        # або: python -m labs.lab01.main
```

## Перевірка стилю (Ruff)

```bash
ruff check --fix .
ruff format .
ruff check .
```

Налаштування Ruff (PEP-8, 79 символів у рядку) — у `pyproject.toml`.
