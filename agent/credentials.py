"""Локальная загрузка зашифрованного ключа Ed25519 (F03, NF01)."""

import getpass
import sys
import warnings
from io import StringIO
from pathlib import Path
from struct import error as StructError

from paramiko import Ed25519Key, PasswordRequiredException, SSHException


class KeyLoadError(Exception):
    """Клиентский ключ недоступен или его нельзя использовать."""


def _prompt() -> str:
    if sys.stdin is None or not sys.stdin.isatty():
        raise KeyLoadError("Для скрытого ввода нужен интерактивный терминал.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            phrase = getpass.getpass("Кодовая фраза ключа Ed25519: ")
    except (getpass.GetPassWarning, EOFError, OSError) as exc:
        raise KeyLoadError("Скрытый ввод кодовой фразы недоступен.") from exc
    if not phrase:
        raise KeyLoadError("Введена пустая кодовая фраза.")
    return phrase


# В 5.1.0 при повреждении контейнера возможны и ошибки декодирования.
_KEY_ERRORS = (SSHException, ValueError, IndexError, AssertionError, StructError)


def load_key(path: Path) -> Ed25519Key:
    try:
        encoded = path.read_text(encoding="ascii")
    except FileNotFoundError as exc:
        raise KeyLoadError("Файл закрытого ключа не найден.") from exc
    except OSError as exc:
        raise KeyLoadError("Не удалось прочитать файл закрытого ключа.") from exc
    except UnicodeError as exc:
        raise KeyLoadError("Ожидается текстовый ключ в формате OpenSSH.") from exc

    # Повторно разбираем те же данные, чтобы файл нельзя было подменить
    # между проверкой наличия шифрования и расшифровкой.
    try:
        Ed25519Key.from_private_key(StringIO(encoded))
    except PasswordRequiredException:
        phrase = _prompt()
    except _KEY_ERRORS as exc:
        raise KeyLoadError("Ключ повреждён или имеет неверный формат.") from exc
    else:
        raise KeyLoadError("Требуется ключ Ed25519, защищённый кодовой фразой.")

    try:
        return Ed25519Key.from_private_key(StringIO(encoded), password=phrase)
    except _KEY_ERRORS as exc:
        raise KeyLoadError(
            "Не удалось открыть ключ Ed25519. Возможна неверная кодовая "
            "фраза, повреждение ключа или несовместимый формат."
        ) from exc
