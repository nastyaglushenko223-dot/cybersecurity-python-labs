"""Завдання 2: Багаторівнева система контролю доступу (варіант 2)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані для варіанту 2
users = {
    "sysadmin02": {
        "role": "system_admin",
        "clearance": 4,
        "department": "Infrastructure",
        "active": True,
    },
    "analyst234": {
        "role": "security_analyst",
        "clearance": 3,
        "department": "SOC",
        "active": True,
    },
    "developer567": {
        "role": "developer",
        "clearance": 2,
        "department": "Development",
        "active": True,
    },
    "intern890": {
        "role": "intern",
        "clearance": 1,
        "department": "HR",
        "active": True,
    },
    "external123": {
        "role": "external",
        "clearance": 1,
        "department": "Vendor",
        "active": False,
    },
}
resources = [
    ("prod_database", 4),
    ("dev_environment", 2),
    ("documentation", 1),
    ("source_code", 3),
    ("server_configs", 4),
    ("test_data", 2),
    ("compliance_docs", 3),
    ("system_logs", 4),
    ("project_files", 2),
    ("public_wiki", 1),
]
security_levels = ("Open", "Internal", "Restricted", "Top Secret")
blocked_users = {"external123", "old_account", "test_user"}


def level_name(level: int) -> str:
    """Повернути текстову назву числового рівня безпеки (1-4)."""
    return security_levels[level - 1]


def print_resources() -> None:
    """Вивести список ресурсів з текстовими рівнями безпеки."""
    print(f"{'Ресурс':<18} | {'Рівень':^6} | {'Назва рівня':<12}")
    print("-" * 42)
    for name, level in resources:
        print(f"{name:<18} | {level:^6} | {level_name(level):<12}")


def check_access(username: str, resource_level: int) -> tuple[bool, str]:
    """Перевірити доступ користувача до ресурсу заданого рівня.

    Повертає кортеж (дозволено, причина_відмови).
    """
    user = users.get(username)
    if user is None:
        return False, "User not found"
    if username in blocked_users:
        return False, "User is blocked"
    if not user["active"]:
        return False, "Account inactive"
    if user["clearance"] >= resource_level:
        return True, ""
    return False, "Insufficient clearance"


def format_decision(username: str, resource: str, level: int) -> str:
    """Сформувати рядок результату перевірки доступу."""
    allowed, reason = check_access(username, level)
    decision = "ALLOW" if allowed else f"DENY ({reason})"
    return f"user={username} resource={resource} -> {decision}"


def main() -> None:
    """Запустити систему контролю доступу."""
    print("=" * 79)
    print("ЗАВДАННЯ 2. Багаторівнева система контролю доступу")
    print(
        f"Студент: {STUDENT_NAME}, група {GROUP_NAME}, "
        f"варіант {VARIANT_NUMBER}"
    )
    print("=" * 79)

    print("Ресурси системи:")
    print_resources()

    # Окрім користувачів системи, перевіряємо облікові записи
    # з blocked_users, яких немає у словнику users (User not found)
    unknown_users = sorted(blocked_users - users.keys())
    usernames = list(users) + unknown_users

    print("\nРезультати перевірки доступу:")
    allowed_total = 0
    for username in usernames:
        print(f"\n[{username}]")
        for resource, level in resources:
            print(format_decision(username, resource, level))
            allowed_total += check_access(username, level)[0]

    checks_total = len(usernames) * len(resources)
    print(
        f"\nВсього перевірок: {checks_total}, ALLOW: {allowed_total}, "
        f"DENY: {checks_total - allowed_total}"
    )


if __name__ == "__main__":
    main()
