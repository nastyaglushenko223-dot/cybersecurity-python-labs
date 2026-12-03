"""Завдання 3: Хешування, CSV-база та JSON-логування (варіант 2).

Алгоритм хешування для варіанту 2: sha3_224.
Мінімальна довжина пароля для варіанту 2: 10 символів.
"""

import csv
import functools
import hashlib
import hmac
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

HASH_ALGORITHM = "sha3_224"
MIN_PASSWORD_LENGTH = 10
SALT_LENGTH = 5
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(SALT_LENGTH)

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_CSV = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
MASK = "********"

# 10 користувачів для реєстрації: (логін, пароль)
users_to_register = (
    ("sysadmin02", "Infr@Admin2024"),
    ("analyst234", "S0C#Analyst!"),
    ("developer567", "Dev3lop#Code"),
    ("intern890", "Intern$Hr2024"),
    ("dbadmin01", "Pr0d_D@tabase"),
    ("auditor11", "Compl1ance&Audit"),
    ("devops42", "C1/CD-Pipeline"),
    ("tester07", "T3st!Environment"),
    ("support15", "Help#Desk2024"),
    ("security99", "Zer0Trust@Net"),
)

# Робоча база користувачів у пам'яті: список кортежів (логін, хеш)
users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Пароль не відповідає вимогам безпеки варіанту."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути шістнадцятковий хеш sha3_224 від `password + salt`.

    Raises:
        ValueError: якщо пароль або сіль порожні (None або "").
        ValidationError: якщо пароль коротший за мінімальну довжину.
    """
    if not password:
        raise ValueError("Пароль не може бути порожнім")
    if not salt:
        raise ValueError("Сіль не може бути порожньою")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів"
        )
    data = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Створити запис користувача (логін, хеш) з персональною сіллю."""
    if not username:
        raise ValueError("Логін не може бути порожнім")
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list, csv_path: Path = USERS_CSV) -> int:
    """Зареєструвати користувачів і записати їх у CSV-файл.

    Формат рядка: логін,хеш_пароля. Тека для файлу створюється
    автоматично. Некоректні записи пропускаються з повідомленням.
    Повертає кількість записаних користувачів.
    """
    records = []
    for username, password in users_list:
        try:
            records.append(create_user(username, password))
        except (ValidationError, ValueError) as error:
            print(f"  [ПРОПУЩЕНО] {username!r}: {error}")

    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as file:
        csv.writer(file).writerows(records)
    return len(records)


def load_users_db(csv_path: Path = USERS_CSV) -> list[tuple[str, str]]:
    """Зчитати базу користувачів з CSV-файлу у список кортежів."""
    with csv_path.open(newline="", encoding="utf-8") as file:
        return [(row[0], row[1]) for row in csv.reader(file) if row]


def print_users_db(database: list[tuple[str, str]]) -> None:
    """Вивести базу користувачів у вигляді таблиці."""
    header = f"{'№':>2} | {'Логін':<12} | Хеш пароля ({HASH_ALGORITHM})"
    print(header)
    print("-" * 75)
    for number, (username, password_hash) in enumerate(database, start=1):
        print(f"{number:>2} | {username:<12} | {password_hash}")


def read_log(log_path: Path = LOG_FILE) -> list[dict]:
    """Прочитати журнал подій; пошкоджений файл вважається порожнім."""
    if not log_path.exists():
        return []
    try:
        with log_path.open(encoding="utf-8") as file:
            entries = json.load(file)
    except json.JSONDecodeError:
        print(
            f"  [ПОПЕРЕДЖЕННЯ] Журнал {log_path.name} пошкоджено, "
            "створюється новий"
        )
        return []
    return entries if isinstance(entries, list) else []


def write_log_entry(entry: dict, log_path: Path = LOG_FILE) -> None:
    """Додати подію в JSON-журнал (масив об'єктів)."""
    try:
        entries = read_log(log_path)
        entries.append(entry)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("w", encoding="utf-8") as file:
            json.dump(entries, file, ensure_ascii=False, indent=4)
    except PermissionError:
        print(f"  [ПОМИЛКА ЛОГУВАННЯ] Немає прав на запис {log_path}")
    except IOError as error:
        print(f"  [ПОМИЛКА ЛОГУВАННЯ] Помилка вводу/виводу: {error}")


def log_event(func):
    """Декоратор: записує кожну спробу входу в labs/lab01/data/log.json.

    Пароль у журнал не потрапляє: позиційні аргументи після логіна та
    іменований аргумент `password` маскуються.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        result = False
        try:
            result = func(*args, **kwargs)
            return result
        finally:
            username = args[0] if args else kwargs.get("username", "")
            safe_args = [arg if i == 0 else MASK for i, arg in enumerate(args)]
            safe_kwargs = {
                key: MASK if key == "password" else value
                for key, value in kwargs.items()
            }
            write_log_entry(
                {
                    "event": func.__name__,
                    "user": username,
                    "result": "success" if result else "failure",
                    "timestamp": datetime.now().strftime(TIMESTAMP_FORMAT),
                    "args": safe_args,
                    "kwargs": safe_kwargs,
                }
            )

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Автентифікувати користувача за логіном і паролем.

    Raises:
        ValueError: якщо логін або пароль порожні.
        ValidationError: якщо пароль коротший за мінімальну довжину.
    """
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми")
    stored_hash = dict(users_db).get(username)
    if stored_hash is None:
        return False
    candidate = generate_hash(password, PERSONAL_SALT)
    # Порівняння за сталий час захищає від timing-атак
    return hmac.compare_digest(candidate, stored_hash)


def demo_generate_hash() -> None:
    """Продемонструвати роботу generate_hash та генерацію винятків."""
    print("\n--- 1. Хешування (generate_hash) ---")
    cases = (
        ("Hello@World1", PERSONAL_SALT),
        ("Hello@World1", "00000"),
        ("", PERSONAL_SALT),
        ("Hello@World1", None),
        ("Short1!", PERSONAL_SALT),
    )
    for password, salt in cases:
        try:
            digest = generate_hash(password, salt)
            print(f"  OK   password={password!r} salt={salt!r} -> {digest}")
        except ValidationError as error:
            print(f"  ValidationError  password={password!r}: {error}")
        except ValueError as error:
            print(f"  ValueError       password={password!r}: {error}")


def demo_registration() -> bool:
    """Зареєструвати користувачів; повернути True у разі успіху."""
    print("\n--- 2. Реєстрація користувачів (create_users) ---")
    print("Демонстрація некоректних даних (не потрапляють у базу):")
    invalid = (("bad_short", "Ab1!"), ("", "Valid#Pass99"), ("no_pass", ""))
    for username, password in invalid:
        try:
            create_user(username, password)
        except ValidationError as error:
            print(f"  ValidationError  {username!r}: {error}")
        except ValueError as error:
            print(f"  ValueError       {username!r}: {error}")

    try:
        saved = create_users(users_to_register)
    except PermissionError:
        print(f"  [ПОМИЛКА] Немає прав на запис у {USERS_CSV}")
        return False
    except IOError as error:
        print(f"  [ПОМИЛКА] Не вдалося записати базу: {error}")
        return False
    print(
        f"Збережено {saved} з {len(users_to_register)} користувачів "
        f"у {USERS_CSV.relative_to(DATA_DIR.parents[2])}"
    )
    return True


def demo_load_db() -> bool:
    """Зчитати CSV у users_db та вивести таблицю."""
    print("\n--- 3. Читання бази даних (users.csv -> users_db) ---")
    try:
        load_users_db(DATA_DIR / "missing_users.csv")
    except FileNotFoundError as error:
        print(f"  FileNotFoundError (демо): {Path(error.filename).name}")

    try:
        users_db[:] = load_users_db()
    except FileNotFoundError:
        print(f"  [ПОМИЛКА] Файл бази не знайдено: {USERS_CSV}")
        return False
    except PermissionError:
        print(f"  [ПОМИЛКА] Немає прав на читання {USERS_CSV}")
        return False
    except IOError as error:
        print(f"  [ПОМИЛКА] Помилка читання бази: {error}")
        return False
    print_users_db(users_db)
    return True


def demo_login() -> None:
    """Виконати серію спроб входу з обробкою винятків."""
    print("\n--- 4. Автентифікація (login + @log_event) ---")
    attempts = (
        (("sysadmin02", "Infr@Admin2024"), {}),
        (("analyst234", "Wrong#Password1"), {}),
        (("hacker", "Brute#Force2024"), {}),
        ((), {"username": "tester07", "password": "T3st!Environment"}),
        (("intern890", ""), {}),
        (("support15", "short"), {}),
    )
    for args, kwargs in attempts:
        username = args[0] if args else kwargs.get("username")
        try:
            ok = login(*args, **kwargs)
            status = "SUCCESS" if ok else "FAILURE (невірний логін/пароль)"
        except ValidationError as error:
            status = f"FAILURE (ValidationError: {error})"
        except ValueError as error:
            status = f"FAILURE (ValueError: {error})"
        print(f"  login({username!r}) -> {status}")


def demo_show_log(last: int = 6) -> None:
    """Вивести останні записи журналу log.json."""
    print(f"\n--- 5. Останні {last} записів журналу log.json ---")
    try:
        entries = read_log()
    except PermissionError:
        print(f"  [ПОМИЛКА] Немає прав на читання {LOG_FILE}")
        return
    except IOError as error:
        print(f"  [ПОМИЛКА] Помилка читання журналу: {error}")
        return
    print(json.dumps(entries[-last:], ensure_ascii=False, indent=4))
    print(f"Всього записів у журналі: {len(entries)}")


def main() -> None:
    """Запустити демонстрацію хешування, CSV-бази та логування."""
    print("=" * 79)
    print("ЗАВДАННЯ 3. Безпечне хешування, CSV-база та JSON-логування")
    print(
        f"Студент: {STUDENT_NAME}, група {GROUP_NAME}, "
        f"варіант {VARIANT_NUMBER}"
    )
    print(
        f"Алгоритм: {HASH_ALGORITHM}, мінімальна довжина пароля: "
        f"{MIN_PASSWORD_LENGTH}, персональна сіль: {PERSONAL_SALT!r}"
    )
    print("=" * 79)

    demo_generate_hash()
    if not demo_registration():
        return
    if not demo_load_db():
        return
    demo_login()
    demo_show_log()


if __name__ == "__main__":
    main()
