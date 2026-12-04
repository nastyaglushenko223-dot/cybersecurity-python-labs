"""Завдання 2 (варіант 2): File Integrity Monitor (FIM).

Режими:
    generate — створити еталонний файл baseline.json;
    check    — порівняти поточний стан каталогу з baseline.json.

Коди завершення: 0 — змін немає / baseline створено,
1 — виявлено аномалії, 2 — помилка вхідних даних.

Запуск з кореня репозиторію:
    python -m labs.lab02.task2 --mode check
    python -m labs.lab02.main analyze --mode check
"""

import argparse
import hashlib
import json
import logging
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from shared.student import VARIANT_NUMBER

LAB_DIR = Path(__file__).resolve().parent
DATA_DIR = LAB_DIR / "data"
VARIANT_DIR = DATA_DIR / f"data_v{VARIANT_NUMBER:02d}"
DEFAULT_SCAN_DIR = VARIANT_DIR / "monitored"
DEFAULT_BASELINE = VARIANT_DIR / "baseline.json"
DEFAULT_LOG_FILE = DATA_DIR / "fim_audit.log"

CHUNK_SIZE = 64 * 1024
SHA256_HEX_LENGTH = 64
REQUIRED_FIELDS = ("path", "sha256", "size", "modified")

EXIT_OK = 0
EXIT_ANOMALIES = 1
EXIT_ERROR = 2

logger = logging.getLogger("fim")
# Окремий логер для тривог: пише лише у файл аудиту
audit_logger = logging.getLogger("fim.audit")


class FimError(Exception):
    """Помилка вхідних даних FIM (каталог, baseline, лог-файл)."""


@dataclass(frozen=True)
class FileRecord:
    """Інформація про файл: шлях, SHA-256, розмір, час модифікації."""

    path: str  # відносний шлях у форматі POSIX (config/app.conf)
    sha256: str
    size: int
    modified: str  # ISO 8601

    @classmethod
    def from_dict(cls, data: dict) -> "FileRecord":
        """Створити запис зі словника baseline.json з перевіркою."""
        if not isinstance(data, dict):
            raise ValueError("запис має бути JSON-об'єктом")
        missing = [name for name in REQUIRED_FIELDS if name not in data]
        if missing:
            raise ValueError(f"відсутні поля: {', '.join(missing)}")
        sha = data["sha256"]
        if not isinstance(sha, str) or len(sha) != SHA256_HEX_LENGTH:
            raise ValueError(f"некоректний sha256 для {data['path']!r}")
        size = data["size"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"некоректний size для {data['path']!r}")
        return cls(str(data["path"]), sha.lower(), size, str(data["modified"]))


@dataclass
class IntegrityReport:
    """Результат порівняння поточного стану з baseline."""

    unchanged: list[str] = field(default_factory=list)
    modified: list[tuple[FileRecord, FileRecord]] = field(default_factory=list)
    created: list[FileRecord] = field(default_factory=list)
    deleted: list[FileRecord] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        """Кількість усіх відстежуваних файлів (baseline ∪ поточні)."""
        return (
            len(self.unchanged)
            + len(self.modified)
            + len(self.created)
            + len(self.deleted)
            + len(self.unreadable)
        )

    @property
    def has_anomalies(self) -> bool:
        """Чи виявлено хоч одну зміну або проблему."""
        return bool(
            self.modified or self.created or self.deleted or self.unreadable
        )


def sha256_of_file(path: Path) -> str:
    """Обчислити SHA-256 файлу, читаючи його блоками."""
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def build_record(path: Path, root: Path) -> FileRecord:
    """Зібрати FileRecord для одного файлу."""
    stat = path.stat()
    modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
    return FileRecord(
        path=path.relative_to(root).as_posix(),
        sha256=sha256_of_file(path),
        size=stat.st_size,
        modified=modified.isoformat(timespec="seconds"),
    )


def scan_directory(
    root: Path, exclude: Sequence[Path] = ()
) -> tuple[dict[str, FileRecord], list[str]]:
    """Рекурсивно просканувати каталог.

    Повертає словник {відносний_шлях: FileRecord} і список файлів,
    які не вдалося прочитати. Символічні посилання пропускаються,
    щоб сканування не виходило за межі каталогу.
    """
    if not root.exists():
        raise FimError(f"Каталог не існує: {root}")
    if not root.is_dir():
        raise FimError(f"Шлях не є каталогом: {root}")

    excluded = {path.resolve() for path in exclude}
    records: dict[str, FileRecord] = {}
    unreadable: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.resolve() in excluded:
            continue
        relative = path.relative_to(root).as_posix()
        try:
            records[relative] = build_record(path, root)
        except OSError as error:
            logger.error("Cannot read %s: %s", relative, error.strerror)
            unreadable.append(relative)
    return records, unreadable


def load_baseline(path: Path) -> dict[str, FileRecord]:
    """Завантажити baseline.json і перевірити його структуру."""
    try:
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
    except FileNotFoundError as error:
        raise FimError(f"Baseline не знайдено: {path}") from error
    except json.JSONDecodeError as error:
        raise FimError(
            f"Baseline пошкоджено (рядок {error.lineno}): {path}"
        ) from error
    except OSError as error:
        raise FimError(f"Не вдалося прочитати baseline: {error}") from error

    if not isinstance(data, list):
        raise FimError("Baseline має містити JSON-масив записів")
    records: dict[str, FileRecord] = {}
    for index, item in enumerate(data, start=1):
        try:
            record = FileRecord.from_dict(item)
        except ValueError as error:
            raise FimError(f"Запис №{index} у baseline: {error}") from error
        records[record.path] = record
    return records


def save_baseline(path: Path, records: dict[str, FileRecord]) -> None:
    """Записати baseline.json (відсортовано за шляхом)."""
    payload = [asdict(records[key]) for key in sorted(records)]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)
            file.write("\n")
    except OSError as error:
        raise FimError(f"Не вдалося записати baseline: {error}") from error


def compare(
    baseline: dict[str, FileRecord],
    current: dict[str, FileRecord],
    unreadable: Sequence[str] = (),
) -> IntegrityReport:
    """Порівняти baseline з поточним станом каталогу."""
    report = IntegrityReport(unreadable=sorted(unreadable))
    skipped = set(unreadable)
    for path in sorted(baseline.keys() | current.keys()):
        if path in skipped:
            continue
        expected = baseline.get(path)
        actual = current.get(path)
        if expected is None:
            report.created.append(actual)
        elif actual is None:
            report.deleted.append(expected)
        elif expected.sha256 != actual.sha256:
            report.modified.append((expected, actual))
        else:
            report.unchanged.append(path)
    return report


def log_anomalies(report: IntegrityReport, root: Path) -> None:
    """Записати кожну тривожну подію у лог через logging.warning."""
    for expected, actual in report.modified:
        audit_logger.warning(
            "[MODIFIED] %s expected_sha256=%s actual_sha256=%s "
            "size %d -> %d B",
            root / expected.path,
            expected.sha256,
            actual.sha256,
            expected.size,
            actual.size,
        )
    for record in report.created:
        audit_logger.warning(
            "[CREATED] %s sha256=%s size=%d B",
            root / record.path,
            record.sha256,
            record.size,
        )
    for record in report.deleted:
        audit_logger.warning(
            "[DELETED] %s expected_sha256=%s",
            root / record.path,
            record.sha256,
        )
    for path in report.unreadable:
        audit_logger.warning("[UNREADABLE] %s", root / path)


def print_report(report: IntegrityReport, root: Path) -> None:
    """Вивести підсумок перевірки цілісності на екран."""
    print("\n=== File Integrity Inspection Summary ===")
    print(f"Total monitored files : {report.total}")
    print(f"Unchanged files       : {len(report.unchanged)}")
    print(f"Modified files        : {len(report.modified)}")
    print(f"Created files         : {len(report.created)}")
    print(f"Deleted files         : {len(report.deleted)}")
    if report.unreadable:
        print(f"Unreadable files      : {len(report.unreadable)}")

    if not report.has_anomalies:
        print("\nNo anomalies detected: directory matches the baseline.")
        return

    print("\n=== Detected Anomalies ===")
    for expected, actual in report.modified:
        print(f"[MODIFIED] {root / expected.path}")
        print(f"    Expected SHA-256 : {expected.sha256}")
        print(f"    Actual SHA-256   : {actual.sha256}")
        print(f"    Size             : {expected.size} B -> {actual.size} B")
    for record in report.created:
        print(f"[CREATED]  {root / record.path} (Size: {record.size} B)")
    for record in report.deleted:
        print(f"[DELETED]  {root / record.path}")
    for path in report.unreadable:
        print(f"[UNREADABLE] {root / path}")


def setup_logging(log_file: Path) -> None:
    """Налаштувати лог у консоль та у файл аудиту."""
    console_format = logging.Formatter("[%(levelname)s] %(message)s")
    file_format = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
    except OSError as error:
        raise FimError(
            f"Не вдалося відкрити лог-файл {log_file}: {error}"
        ) from error
    file_handler.setFormatter(file_format)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(console_format)

    for item in (logger, audit_logger):
        for handler in list(item.handlers):  # повторний запуск у процесі
            item.removeHandler(handler)
            handler.close()
        item.setLevel(logging.INFO)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    audit_logger.addHandler(file_handler)
    audit_logger.propagate = False


def run_generate(scan_dir: Path, baseline: Path, log_file: Path, force: bool):
    """Режим generate: створити еталонний baseline.json."""
    if baseline.exists() and not force:
        raise FimError(
            f"Baseline уже існує: {baseline}. Вкажіть інший --baseline "
            "або додайте --force для перезапису"
        )
    logger.info("Scanning directory: %s", scan_dir)
    records, unreadable = scan_directory(
        scan_dir, exclude=(baseline, log_file)
    )
    save_baseline(baseline, records)
    logger.info("Baseline with %d file(s) saved to %s", len(records), baseline)
    if unreadable:
        logger.warning("%d file(s) skipped: not readable", len(unreadable))
    return EXIT_OK


def run_check(scan_dir: Path, baseline: Path, log_file: Path) -> int:
    """Режим check: порівняти каталог з baseline.json."""
    logger.info("Loading baseline file: %s", baseline)
    expected = load_baseline(baseline)
    logger.info("Scanning directory: %s", scan_dir)
    current, unreadable = scan_directory(
        scan_dir, exclude=(baseline, log_file)
    )

    report = compare(expected, current, unreadable)
    print_report(report, scan_dir)
    if report.has_anomalies:
        log_anomalies(report, scan_dir)
        logger.warning(
            "Security alerts detected! Check audit log at %s", log_file
        )
        return EXIT_ANOMALIES
    logger.info("Integrity check passed")
    return EXIT_OK


def add_cli_arguments(parser: argparse.ArgumentParser) -> None:
    """Додати аргументи FIM до парсера (спільно з labs.lab02.main)."""
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_SCAN_DIR,
        help="каталог для моніторингу (типово: %(default)s)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="шлях до еталонного JSON-файлу (типово: %(default)s)",
    )
    parser.add_argument(
        "--mode",
        choices=("generate", "check"),
        required=True,
        help="generate — створити baseline, check — перевірити цілісність",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=DEFAULT_LOG_FILE,
        help="файл журналу аудиту (типово: %(default)s)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="дозволити перезапис наявного baseline у режимі generate",
    )


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.task2",
        description="File Integrity Monitor: контроль змін у каталозі "
        "за SHA-256 (варіант 2)",
    )
    add_cli_arguments(parser)
    return parser


def short_path(path: Path) -> Path:
    """Показати шлях відносно поточного каталогу, якщо це можливо."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        return path


def run(args: argparse.Namespace) -> int:
    """Виконати FIM за розібраними аргументами; повернути код виходу."""
    args.dir = short_path(args.dir)
    args.baseline = short_path(args.baseline)
    args.log_file = short_path(args.log_file)
    try:
        setup_logging(args.log_file)
        if args.mode == "generate":
            return run_generate(
                args.dir, args.baseline, args.log_file, args.force
            )
        return run_check(args.dir, args.baseline, args.log_file)
    except FimError as error:
        if logger.handlers:
            logger.error("%s", error)
        else:
            print(f"[ERROR] {error}", file=sys.stderr)
        return EXIT_ERROR


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI."""
    return run(build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
