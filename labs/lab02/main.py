"""Головний файл ЛР №2.

Команди (запуск з кореня репозиторію):
    python -m labs.lab02.main demo
        демонстрація ООП-моделі (Завдання 1);
    python -m labs.lab02.main analyze --mode check [інші параметри]
        File Integrity Monitor (Завдання 2, варіант 2).
"""

import argparse
import sys
from collections.abc import Sequence

from labs.lab02 import task1, task2
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def print_header(title: str) -> None:
    """Вивести заголовок з даними студента."""
    print("=" * 79)
    print(f"Лабораторна робота №2. {title}")
    print(
        f"Виконала: {STUDENT_NAME}, група {GROUP_NAME}, "
        f"варіант {VARIANT_NUMBER}"
    )
    print("=" * 79)


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер з підкомандами demo та analyze."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2: ООП-модель користувачів та FIM-утиліта",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="демонстрація Завдання 1 (ООП)")
    analyze = commands.add_parser(
        "analyze",
        help="Завдання 2: File Integrity Monitor (варіант 2)",
        description="File Integrity Monitor: контроль змін за SHA-256",
    )
    task2.add_cli_arguments(analyze)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Розібрати команду та запустити відповідне завдання."""
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        print_header("Завдання 1: модель користувача й облікового запису")
        task1.run_demo()
        return 0
    print_header("Завдання 2: File Integrity Monitor (FIM)")
    return task2.run(args)


if __name__ == "__main__":
    sys.exit(main())
