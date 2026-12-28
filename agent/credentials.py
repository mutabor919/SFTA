"""Локальная загрузка зашифрованного ключа OpenSSH (F03, NF01)."""

import getpass
import sys
import warnings
from io import StringIO
from pathlib import Path
from struct import error as StructError

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_ssh_private_key
from paramiko import Ed25519Key, PasswordRequiredException, PKey, RSAKey, SSHException

MIN_RSA_BITS = 2048


class KeyLoadError(Exception):
    """Клиентский ключ недоступен или его нельзя использовать."""


def _prompt() -> str:
    if sys.stdin is None or not sys.stdin.isatty():
        raise KeyLoadError("Для скрытого ввода нужен интерактивный терминал.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            phrase = getpass.getpass("Кодовая фраза закрытого ключа: ")
    except (getpass.GetPassWarning, EOFError, OSError) as exc:
        raise KeyLoadError("Скрытый ввод кодовой фразы недоступен.") from exc
    if not phrase:
        raise KeyLoadError("Введена пустая кодовая фраза.")
    return phrase


_KEY_ERRORS = (
    SSHException, ValueError, TypeError, IndexError, AssertionError, StructError,
    ArithmeticError, UnsupportedAlgorithm, InvalidTag,
)


def load_key(path: Path, client_key_type: str = "ed25519") -> PKey:
    if client_key_type == "rsa":
        loader = RSAKey
    elif client_key_type == "ed25519":
        loader = Ed25519Key
    else:
        raise KeyLoadError("Неизвестный тип клиентского ключа.")

    try:
        encoded = path.read_text(encoding="ascii").strip()
    except FileNotFoundError as exc:
        raise KeyLoadError("Файл закрытого ключа не найден.") from exc
    except OSError as exc:
        raise KeyLoadError("Не удалось прочитать файл закрытого ключа.") from exc
    except UnicodeError as exc:
        raise KeyLoadError("Ожидается текстовый ключ в формате OpenSSH.") from exc

    begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
    end = "-----END OPENSSH PRIVATE KEY-----"
    if not (
        encoded.startswith(begin)
        and encoded.endswith(end)
        and encoded.count(begin) == encoded.count(end) == 1
    ):
        raise KeyLoadError("Ожидается один закрытый ключ в формате OpenSSH.")

    # Paramiko принимает незашифрованный ключ даже с переданным password.
    # Проверяем необходимость фразы по той же копии данных из файла.
    try:
        loader.from_private_key(StringIO(encoded))
    except PasswordRequiredException:
        pass
    except _KEY_ERRORS as exc:
        raise KeyLoadError("Ключ повреждён или имеет неверный формат.") from exc
    else:
        raise KeyLoadError("Требуется закрытый ключ, защищённый кодовой фразой.")

    phrase = _prompt()
    try:
        if loader is RSAKey:
            # cryptography дополнительно сверяет тип и открытые поля
            # в обеих частях контейнера OpenSSH перед созданием RSAKey.
            private = load_ssh_private_key(
                encoded.encode("ascii"), password=phrase.encode("utf-8")
            )
            if not isinstance(private, RSAPrivateKey):
                raise KeyLoadError("Ожидается закрытый ключ RSA.")
            key = RSAKey(key=private)
        else:
            key = Ed25519Key.from_private_key(StringIO(encoded), password=phrase)
    except _KEY_ERRORS as exc:
        raise KeyLoadError(
            "Не удалось открыть ключ. Проверьте кодовую фразу, тип ключа "
            "и формат OpenSSH."
        ) from exc

    if not isinstance(key, loader) or not key.can_sign():
        raise KeyLoadError("Нет закрытого ключа выбранного типа для подписи.")
    if isinstance(key, RSAKey) and key.get_bits() < MIN_RSA_BITS:
        raise KeyLoadError(f"Ключ RSA клиента должен иметь не менее {MIN_RSA_BITS} бит.")
    return key
