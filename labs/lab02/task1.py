"""Завдання 1: користувач, сеанс, аудит та обліковий запис."""

import hashlib
import hmac
import ipaddress
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

PBKDF2_ALGORITHM = "sha256"
PBKDF2_ITERATIONS = 600_000  # рекомендація OWASP для PBKDF2-HMAC-SHA256
SALT_SIZE_BYTES = 16
MIN_PASSWORD_LENGTH = 8
SESSION_TIMEOUT_SEC = 900

# Локальна частина: латинська літера + ще 2-63 символи [A-Za-z0-9_];
# домен: мітки з літер, цифр і дефісів, принаймні одна крапка.
EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}"
)

ACTION_LOGIN_SUCCESS = "login_success"
ACTION_LOGIN_FAILURE = "login_failure"
ACTION_LOGOUT = "logout"
ACTION_SESSION_EXPIRED = "session_expired"


def utc_now() -> datetime:
    """Повернути поточний час UTC з інформацією про часовий пояс."""
    return datetime.now(timezone.utc)


class User:
    """Користувач системи з безпечним зберіганням пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
        password: str | None = None,
    ) -> None:
        if not isinstance(username, str) or not username.strip():
            raise ValueError("username не може бути порожнім")
        self.username = username
        self.email = email  # перевірка через сеттер @property
        self.role = role
        self.active = active
        self.__password_hash: bytes | None = None
        self.__password_salt: bytes | None = None
        if password is not None:
            self.set_password(password)

    @property
    def email(self) -> str:
        """Електронна пошта користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def _derive(password: str, salt: bytes) -> bytes:
        """Обчислити PBKDF2-HMAC-SHA256 від пароля з сіллю."""
        return hashlib.pbkdf2_hmac(
            PBKDF2_ALGORITHM,
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )

    def set_password(self, password: str) -> None:
        """Встановити новий пароль (зберігається лише хеш і сіль)."""
        if (
            not isinstance(password, str)
            or len(password) < MIN_PASSWORD_LENGTH
        ):
            raise ValueError(
                f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів"
            )
        self.__password_salt = os.urandom(SALT_SIZE_BYTES)
        self.__password_hash = self._derive(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        """Перевірити пароль, порівнюючи хеші за сталий час."""
        if (
            not isinstance(password, str)
            or self.__password_hash is None
            or self.__password_salt is None
        ):
            return False
        candidate = self._derive(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Деактивувати обліковий запис."""
        self.active = False

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        return (
            f"User {self.username} <{self.email}> "
            f"role={self.role} status={status}"
        )


class Admin(User):
    """Адміністратор: користувач із набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        permissions: Iterable[str] | None = None,
        active: bool = True,
        password: str | None = None,
    ) -> None:
        super().__init__(username, email, "admin", active, password)
        # Нова множина для кожного об'єкта (без змінюваного default)
        self.permissions: set[str] = set(permissions or ())

    def grant_permission(self, permission: str) -> None:
        """Надати дозвіл."""
        if not isinstance(permission, str) or not permission:
            raise ValueError("Назва дозволу не може бути порожньою")
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> bool:
        """Відкликати дозвіл; повернути True, якщо він був наданий."""
        if permission in self.permissions:
            self.permissions.remove(permission)
            return True
        return False

    def has_permission(self, permission: str) -> bool:
        """Перевірити наявність дозволу."""
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) or "немає"
        return f"{super().__str__()} permissions=[{perms}]"


@dataclass
class Session:
    """Сеанс користувача: IP-адреса та час активності (UTC)."""

    ip: str
    login_time: datetime = field(default_factory=utc_now)
    last_activity: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        ipaddress.ip_address(self.ip)  # ValueError для некоректної IP

    def touch(self) -> None:
        """Оновити час останньої активності."""
        self.last_activity = utc_now()

    def is_active(self, timeout_sec: int) -> bool:
        """Перевірити, чи не минув таймаут з моменту останньої дії."""
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int):
            raise TypeError("timeout_sec має бути цілим числом")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = utc_now() - self.last_activity
        return idle < timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        time_format = "%Y-%m-%d %H:%M:%S %Z"
        return (
            f"Session ip={self.ip} "
            f"login={self.login_time.strftime(time_format)} "
            f"last_activity={self.last_activity.strftime(time_format)}"
        )


@dataclass(frozen=True)
class AuditEntry:
    """Незмінний запис журналу аудиту."""

    timestamp: datetime
    username: str
    action: str
    details: str = ""

    def __str__(self) -> str:
        moment = self.timestamp.strftime("%Y-%m-%d %H:%M:%S %Z")
        extra = f" ({self.details})" if self.details else ""
        return f"{moment} | {self.username:<10} | {self.action}{extra}"


class AuditLog:
    """Журнал подій безпеки (паролі сюди ніколи не записуються)."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    def add_log(
        self, username: str, action: str, details: str = ""
    ) -> AuditEntry:
        """Додати подію з поточним часом UTC."""
        entry = AuditEntry(utc_now(), username, action, details)
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        """Копія записів лише для читання."""
        return tuple(self._entries)

    def show_all(self) -> None:
        """Вивести всі записи журналу."""
        for number, entry in enumerate(self._entries, start=1):
            print(f"  {number:>2}. {entry}")

    def __len__(self) -> int:
        return len(self._entries)


class UserAccount:
    """Обліковий запис: композиція User, Session та AuditLog."""

    # Дозволені ключі для account[key] і очікувані типи значень.
    # Хеш і сіль пароля навмисно відсутні.
    _ITEM_TYPES: dict[str, tuple[type, ...]] = {
        "user": (User,),
        "session": (Session, type(None)),
        "audit_log": (AuditLog,),
        "email": (str,),
        "role": (str,),
        "active": (bool,),
    }
    _USER_FIELDS = frozenset({"email", "role", "active"})

    def __init__(
        self,
        user: User,
        audit_log: AuditLog | None = None,
        session: Session | None = None,
    ) -> None:
        if not isinstance(user, User):
            raise TypeError("user має бути об'єктом User")
        self.user = user
        self.audit_log = audit_log if audit_log is not None else AuditLog()
        self.session = session

    def login(self, username: str, password: str, ip: str) -> bool:
        """Автентифікувати користувача; сеанс лише після успіху."""
        # Пароль перевіряється завжди, щоб час відповіді не видавав,
        # чи існує логін
        password_ok = self.user.check_password(password)
        if username != self.user.username or not password_ok:
            self.audit_log.add_log(
                username, ACTION_LOGIN_FAILURE, f"invalid credentials, ip={ip}"
            )
            return False
        if not self.user.active:
            self.audit_log.add_log(
                username, ACTION_LOGIN_FAILURE, f"account inactive, ip={ip}"
            )
            return False
        self.session = Session(ip=ip)
        self.session.touch()
        self.audit_log.add_log(username, ACTION_LOGIN_SUCCESS, f"ip={ip}")
        return True

    def is_authenticated(self) -> bool:
        """Перевірити чинність сеансу (перевірка його не подовжує)."""
        if self.session is None:
            return False
        if self.session.is_active(SESSION_TIMEOUT_SEC):
            return True
        self.audit_log.add_log(
            self.user.username,
            ACTION_SESSION_EXPIRED,
            f"idle > {SESSION_TIMEOUT_SEC} s",
        )
        self.session = None
        return False

    def logout(self) -> bool:
        """Завершити сеанс; повернути False, якщо сеансу не було."""
        if self.session is None:
            return False
        ip = self.session.ip
        self.session = None
        self.audit_log.add_log(self.user.username, ACTION_LOGOUT, f"ip={ip}")
        return True

    def __getitem__(self, key: str):
        if key not in self._ITEM_TYPES:
            raise KeyError(key)
        if key in self._USER_FIELDS:
            return getattr(self.user, key)
        return getattr(self, key)

    def __setitem__(self, key: str, value) -> None:
        if key not in self._ITEM_TYPES:
            raise KeyError(key)
        expected = self._ITEM_TYPES[key]
        # bool є підкласом int, тому перевіряємо тип суворо
        if not isinstance(value, expected) or (
            isinstance(value, bool) and bool not in expected
        ):
            names = " | ".join(t.__name__ for t in expected)
            raise TypeError(
                f"{key!r} очікує {names}, а не {type(value).__name__}"
            )
        if key in self._USER_FIELDS:
            setattr(self.user, key, value)
        else:
            setattr(self, key, value)


def _section(title: str) -> None:
    print(f"\n--- {title} ---")


def run_demo() -> None:
    """Продемонструвати роботу класів Завдання 1."""
    _section("1. Створення користувачів")
    alice = User("alice", "alice_k@example.com", password="S3cure#Pass")
    root = Admin(
        "root_adm",
        "root_admin@corp.example.ua",
        permissions=["read_logs"],
        password="Adm1n!Strong",
    )
    print(f"  {alice}")
    print(f"  {root}")
    try:
        print(alice.__password_hash)
    except AttributeError:
        print("  alice.__password_hash -> AttributeError (name mangling)")
    print(f"  Пароль у str(user) не показується: {'S3cure' not in str(alice)}")

    account = UserAccount(alice)

    _section("2. Вхід у систему")
    ok = account.login("alice", "wrong-password", "192.168.1.50")
    print(f"  Невірний пароль         -> login={ok}")
    ok = account.login("mallory", "S3cure#Pass", "203.0.113.7")
    print(f"  Чужий логін             -> login={ok}")
    ok = account.login("alice", "S3cure#Pass", "192.168.1.10")
    print(f"  Правильний пароль       -> login={ok}")
    print(f"  is_authenticated()      -> {account.is_authenticated()}")
    print(f"  Сеанс: {account['session']}")

    _section("3. Зміна email з валідацією")
    for new_email in (
        "alice_new@mail.example.com",
        "1alice@mail.com",
        "al@mail.com",
        "alice@localhost",
        "аліса@mail.ua",
    ):
        try:
            account["email"] = new_email
            print(f"  OK          {new_email!r}")
        except ValueError as error:
            print(f"  ValueError  {error}")
    print(f"  Поточний email: {account['email']}")

    _section("4. Доступ через __getitem__ / __setitem__")
    account["role"] = "auditor"
    print(f"  account['role'] = 'auditor' -> {account['user']}")
    try:
        account["active"] = "yes"
    except TypeError as error:
        print(f"  TypeError: {error}")
    for key in ("password_hash", "_User__password_salt"):
        try:
            account[key]
        except KeyError:
            print(f"  account[{key!r}] -> KeyError (секрети недоступні)")

    _section("5. Права адміністратора")
    root.grant_permission("manage_users")
    root.grant_permission("edit_firewall")
    print(f"  Після grant: {root}")
    print(
        f"  has_permission('manage_users') -> "
        f"{root.has_permission('manage_users')}"
    )
    print(
        f"  revoke('edit_firewall') -> "
        f"{root.revoke_permission('edit_firewall')}"
    )
    print(
        f"  revoke('delete_db')     -> {root.revoke_permission('delete_db')}"
    )
    print(f"  Після revoke: {root}")

    _section(f"6. Завершення сеансу за таймаутом ({SESSION_TIMEOUT_SEC} с)")
    # Імітуємо бездіяльність: зсуваємо останню активність у минуле
    account.session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    print(
        f"  is_authenticated() після простою -> {account.is_authenticated()}"
    )
    print(f"  Сеанс після таймауту: {account['session']}")
    try:
        Session("10.0.0.1").is_active(0)
    except ValueError as error:
        print(f"  is_active(0) -> ValueError: {error}")

    _section("7. Повторний вхід і вихід із системи")
    print(
        f"  login  -> {account.login('alice', 'S3cure#Pass', '192.168.1.10')}"
    )
    print(f"  logout -> {account.logout()}")
    print(f"  logout (повторно) -> {account.logout()}")
    print(f"  is_authenticated() -> {account.is_authenticated()}")

    _section("8. Деактивований обліковий запис")
    alice.deactivate()
    print(f"  {alice}")
    print(
        f"  login -> {account.login('alice', 'S3cure#Pass', '192.168.1.10')}"
    )

    _section(f"9. Журнал аудиту ({len(account.audit_log)} записів)")
    account.audit_log.show_all()


if __name__ == "__main__":
    run_demo()
