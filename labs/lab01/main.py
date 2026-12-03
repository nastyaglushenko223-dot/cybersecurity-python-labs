"""Головний файл ЛР №1: демонстрація роботи всіх трьох завдань.

Запуск з кореня репозиторію (будь-який варіант):
    python labs/lab01/main.py
    python -m labs.lab01.main
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from labs.lab01 import task1, task2, task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main() -> None:
    """Послідовно запустити завдання 1, 2 та 3."""
    print("#" * 79)
    print("Лабораторна робота №1. Основи розробки на Python, Git та PEP-8")
    print(f"Виконала: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}    Варіант: {VARIANT_NUMBER}")
    print("#" * 79, end="\n\n")

    for task in (task1, task2, task3):
        task.main()
        print()


if __name__ == "__main__":
    main()
