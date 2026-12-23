"""Передача одного файла с проверкой размера и защитой назначения (F04–F07)."""

import os
import posixpath
import stat
from collections.abc import Callable
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

import paramiko

from .config import SSHConfig
from .journal import logger
from .ssh_client import ssh_session

Progress = Callable[[int, int], None]
Report = Callable[[str], None]
_SFTP_ERRORS = (OSError, EOFError, paramiko.SSHException, paramiko.SFTPError)


class TransferError(Exception):
    """Файловая операция не выполнена или её результат не подтверждён."""


def _check_paths(command: str, local: str, remote: str) -> Path:
    if not local.strip() or local.endswith(("/", "\\")):
        raise TransferError("Укажите локальный путь с именем файла.")
    if (
        not remote.strip()
        or "\\" in remote
        or posixpath.basename(remote) in ("", ".", "..")
    ):
        raise TransferError("Укажите удалённый путь POSIX с именем файла.")

    path = Path(local)
    if path.is_reserved() or (os.name == "nt" and ":" in path.name):
        raise TransferError("Недопустимое имя локального файла Windows.")
    if command == "put":
        if not path.is_file():
            raise TransferError("Локальный исходный файл отсутствует или недоступен.")
    elif command == "get":
        if not path.parent.is_dir():
            raise TransferError("Локальный каталог назначения недоступен.")
        if os.path.lexists(path):
            raise TransferError("Локальный файл назначения уже существует.")
    else:
        raise TransferError("Ожидается операция put или get.")
    return path


def _put(
    sftp: paramiko.SFTPClient,
    local: Path,
    remote: str,
    progress: Progress,
    report: Report,
) -> int:
    size = local.stat().st_size
    parent = posixpath.dirname(remote) or "."
    if not stat.S_ISDIR(sftp.stat(parent).st_mode or 0):
        raise TransferError("Удалённый каталог назначения недоступен.")
    try:
        sftp.lstat(remote)
    except FileNotFoundError:
        pass
    else:
        raise TransferError("Удалённый файл назначения уже существует.")

    # put открывает путь с усечением. Создаём отдельный каталог для этой попытки.
    directory = posixpath.join(parent, f".sfta-{uuid4().hex}.part")
    temporary = posixpath.join(directory, "data")
    try:
        sftp.mkdir(directory, mode=0o700)
    except (
        TimeoutError, ConnectionError, EOFError, paramiko.SSHException, KeyboardInterrupt
    ):
        logger.warning("Создание временного каталога на сервере не подтверждено.")
        report(f"Создание временного каталога не подтверждено. Проверьте {directory}")
        raise
    published = False
    try:
        result = sftp.put(str(local), temporary, callback=progress, confirm=True)
        if result.st_size != size:
            raise TransferError("Размер загруженного файла отличается от исходного.")
        # Стандартный SFTP rename отказывает, если имя успел занять другой клиент.
        try:
            sftp.rename(temporary, remote)
        except (*_SFTP_ERRORS, KeyboardInterrupt):
            logger.warning("Сервер не подтвердил переименование файла.")
            report("Переименование не подтверждено. Проверьте назначение на сервере.")
            raise
        published = True
        return size
    finally:
        try:
            if not published:
                try:
                    sftp.remove(temporary)
                except FileNotFoundError:
                    pass
            sftp.rmdir(directory)
        except _SFTP_ERRORS:
            logger.warning("Очистка временного каталога на сервере не подтверждена.")
            report(f"Не удалось подтвердить очистку на сервере. Проверьте {directory}")


def _get(
    sftp: paramiko.SFTPClient,
    local: Path,
    remote: str,
    progress: Progress,
    report: Report,
) -> int:
    source = sftp.stat(remote)
    if not stat.S_ISREG(source.st_mode or 0) or source.st_size is None:
        raise TransferError("Удалённый источник должен быть обычным файлом.")

    with NamedTemporaryFile(
        dir=local.parent, prefix=".sfta-", suffix=".part", delete=False
    ) as stream:
        temporary = Path(stream.name)
    moved = False
    try:
        sftp.get(remote, str(temporary), callback=progress, prefetch=False)
        if temporary.stat().st_size != source.st_size:
            raise TransferError("Размер скачанного файла отличается от исходного.")
        if os.name == "nt":
            temporary.rename(local)
            moved = True
        else:
            # В POSIX rename заменяет существующий файл. link требует свободное имя.
            os.link(temporary, local)
        return source.st_size
    finally:
        if not moved:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                logger.warning("Не удалось удалить локальный временный файл.")
                report(f"Не удалось удалить локальный временный файл {temporary}")


def transfer(
    config: SSHConfig,
    command: str,
    local: str,
    remote: str,
    progress: Progress,
    report: Report,
) -> int:
    try:
        path = _check_paths(command, local, remote)
    except OSError as exc:
        raise TransferError("Не удалось проверить локальный путь.") from exc
    operation = _put if command == "put" else _get
    with ssh_session(config, report) as client:
        try:
            direction = "клиент → сервер" if command == "put" else "сервер → клиент"
            logger.info("Начало операции SFTP. Направление: %s.", direction)
            sftp = client.open_sftp()
            if sftp is None:
                raise TransferError("Не удалось открыть сеанс SFTP.")
            with sftp:
                sftp.get_channel().settimeout(config.connect_timeout)
                size = operation(sftp, path, remote, progress, report)
            logger.info("Передача SFTP завершена (%s), %d байт.", direction, size)
            return size
        except (TimeoutError, ConnectionError):
            raise
        except FileNotFoundError as exc:
            raise TransferError("Файл или каталог не найден.") from exc
        except FileExistsError as exc:
            raise TransferError("Имя назначения уже занято.") from exc
        except PermissionError as exc:
            raise TransferError("Нет доступа к файлу или каталогу.") from exc
        except (OSError, paramiko.SFTPError) as exc:
            raise TransferError("Ошибка SFTP. Проверьте пути и права доступа.") from exc
