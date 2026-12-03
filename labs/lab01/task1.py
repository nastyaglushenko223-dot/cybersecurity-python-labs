"""Завдання 1: Комплексний аналізатор надійності паролів (варіант 2)."""

import random
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані для варіанту 2
passwords = [
    "Hello123!",
    "simple",
    "CompL3x@Pass",
    "password",
    "Str0ng#2023",
    "weak",
    "MySecur3!",
    "12345",
    "Advanced@1",
    "basic",
]
criteria = {
    "min_length": 10,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
forbidden_passwords = {
    "password",
    "simple",
    "weak",
    "basic",
    "12345",
    "hello",
}

LEVEL_FORBIDDEN = "Заборонений"
LEVEL_WEAK = "Слабкий"
LEVEL_MEDIUM = "Середній"
LEVEL_STRONG = "Сильний"
LEVEL_VERY_STRONG = "Дуже сильний"

DUPLICATES_COUNT = 3


def add_random_duplicates(
    password_list: list[str],
    count: int = DUPLICATES_COUNT,
) -> list[int]:
    """Додати дублікати паролів за випадковими індексами в кінець.

    Імітує повторне використання паролів. Повертає список згенерованих
    індексів (3 різні індекси з початкового списку).
    """
    indices = random.sample(range(len(password_list)), count)
    for index in indices:
        password_list.append(password_list[index])
    return indices


def character_groups(password: str) -> dict[str, bool]:
    """Визначити, які групи символів присутні в паролі."""
    return {
        "digits": any(ch.isdigit() for ch in password),
        "upper": any(ch.isupper() for ch in password),
        "lower": any(ch.islower() for ch in password),
        "special": any(ch in string.punctuation for ch in password),
    }


def meets_all_criteria(groups: dict[str, bool], rules: dict) -> bool:
    """Перевірити, чи виконані всі обов'язкові критерії з `rules`."""
    required = {
        "digits": rules.get("require_digits", False),
        "upper": rules.get("require_upper", False),
        "special": rules.get("require_special", False),
    }
    return all(groups[name] for name, needed in required.items() if needed)


def classify_password(
    password: str,
    all_passwords: list[str],
    rules: dict,
    forbidden: set[str],
) -> str:
    """Оцінити надійність одного пароля за алгоритмом з методички."""
    min_length = rules["min_length"]

    # 1. Заборонений: у чорному списку або коротший за мінімум
    if password.lower() in forbidden or len(password) < min_length:
        return LEVEL_FORBIDDEN

    groups = character_groups(password)

    # 2. Сильний / Дуже сильний: виконані всі критерії безпеки
    if meets_all_criteria(groups, rules):
        is_unique = all_passwords.count(password) == 1
        if len(password) >= min_length + 4 and is_unique:
            return LEVEL_VERY_STRONG
        return LEVEL_STRONG

    # 3. Середній: мінімальна довжина + кілька (не всі) груп символів
    if sum(groups.values()) >= 2:
        return LEVEL_MEDIUM

    # 4. Слабкий: не заборонений, але виконує лише один критерій
    return LEVEL_WEAK


def yes_no(flag: bool) -> str:
    """Перетворити булеве значення на коротку позначку для таблиці."""
    return "+" if flag else "-"


def print_report(
    password_list: list[str],
    rules: dict,
    forbidden: set[str],
) -> None:
    """Вивести результати аналізу у табличному форматі."""
    header = (
        f"{'№':>2} | {'Пароль':<14} | {'Довж.':>5} | {'Цифра':^5} | "
        f"{'Вел.':^4} | {'Мал.':^4} | {'Спец.':^5} | {'Унік.':^5} | "
        f"{'Рівень':<12}"
    )
    print(header)
    print("-" * len(header))
    for number, password in enumerate(password_list, start=1):
        groups = character_groups(password)
        level = classify_password(password, password_list, rules, forbidden)
        unique = password_list.count(password) == 1
        print(
            f"{number:>2} | {password:<14} | {len(password):>5} | "
            f"{yes_no(groups['digits']):^5} | {yes_no(groups['upper']):^4} | "
            f"{yes_no(groups['lower']):^4} | "
            f"{yes_no(groups['special']):^5} | {yes_no(unique):^5} | "
            f"{level:<12}"
        )


def print_summary(
    password_list: list[str],
    rules: dict,
    forbidden: set[str],
) -> None:
    """Вивести кількість паролів кожного рівня надійності."""
    levels = (
        LEVEL_FORBIDDEN,
        LEVEL_WEAK,
        LEVEL_MEDIUM,
        LEVEL_STRONG,
        LEVEL_VERY_STRONG,
    )
    counts = dict.fromkeys(levels, 0)
    for password in password_list:
        level = classify_password(password, password_list, rules, forbidden)
        counts[level] += 1
    print("\nПідсумок за рівнями:")
    for level, amount in counts.items():
        print(f"  {level:<12}: {amount}")


def main() -> None:
    """Запустити аналізатор надійності паролів."""
    print("=" * 79)
    print("ЗАВДАННЯ 1. Комплексний аналізатор надійності паролів")
    print(
        f"Студент: {STUDENT_NAME}, група {GROUP_NAME}, "
        f"варіант {VARIANT_NUMBER}"
    )
    print("=" * 79)

    password_list = list(passwords)
    indices = add_random_duplicates(password_list)
    duplicated = [password_list[i] for i in indices]
    print(f"Критерії: {criteria}")
    print(f"Випадкові індекси для дублювання: {indices}")
    print(f"Додані дублікати: {duplicated}\n")

    print_report(password_list, criteria, forbidden_passwords)
    print_summary(password_list, criteria, forbidden_passwords)


if __name__ == "__main__":
    main()
