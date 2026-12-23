"""Проверка SSH, передача файлов и диагностика ошибок (F04–F07)."""

import argparse
import logging
import socket
import sys
from pathlib import Path

import paramiko
from paramiko.ssh_exception import (
    IncompatiblePeer,
    NoValidConnectionsError,
    PartialAuthentication,
)

from .config import ConfigError, load_config
from .credentials import KeyLoadError
from .journal import command_log, logger
from .sftp_client import TransferError, transfer
from .ssh_client import TrustError, check_connection

# Внутренние трассировки Paramiko не должны попадать в терминал или журнал.
logging.getLogger("paramiko").addHandler(logging.NullHandler())


def _error(message: str, code: int) -> int:
    logger.error("Команда завершилась с кодом %d. %s", code, message)
    print(f"Ошибка: {message}", file=sys.stderr)
    return code


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m agent",
        description="SFTA — проверка SSH и передача файлов по SFTP без перезаписи.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("config.toml"),
        metavar="ФАЙЛ",
        help="путь к TOML (по умолчанию config.toml)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="проверить сервер и вход по ключу")
    # Сохраняем также прежний синтаксис check --config ФАЙЛ.
    check.add_argument("--config", type=Path, default=argparse.SUPPRESS)
    put = commands.add_parser("put", help="загрузить файл на сервер")
    get = commands.add_parser("get", help="скачать файл с сервера")
    local = "локальный путь с именем файла"
    remote = "путь на сервере с именем файла, разделитель /"
    put.add_argument("local", metavar="LOCAL_PATH", help=local)
    put.add_argument("remote", metavar="REMOTE_PATH", help=remote)
    get.add_argument("remote", metavar="REMOTE_PATH", help=remote)
    get.add_argument("local", metavar="LOCAL_PATH", help=local)
    return parser.parse_args()


def main() -> int:
    try:
        args = _arguments()
    except SystemExit as exc:
        if exc.code:
            with command_log("CLI"):
                logger.error("Ошибка аргументов при запуске SFTA. Код %d.", exc.code)
        raise

    with command_log(args.command):
        logger.info("Запуск SFTA.")
        return _run(args)


def _run(args: argparse.Namespace) -> int:
    last_percent = -1

    def progress(done: int, total: int) -> None:
        nonlocal last_percent
        if total and done < total:
            percent = done * 100 // total
            if percent > last_percent:
                print(f"Передано {done} из {total} байт ({percent}%)", flush=True)
                last_percent = percent

    try:
        config = load_config(args.config)
        if args.command == "check":
            check_connection(config, print)
        else:
            size = transfer(
                config, args.command, args.local, args.remote, progress, print
            )
            print(f"Передано {size} из {size} байт (100%). Соединение закрыто.")
    except ConfigError as exc:
        return _error(str(exc), 2)
    except KeyLoadError as exc:
        return _error(str(exc), 3)
    except TransferError as exc:
        return _error(str(exc), 7)
    except TrustError as exc:
        return _error(str(exc), 4)
    except paramiko.BadHostKeyException:
        return _error("Ключ сервера не совпадает с записью known_hosts.", 4)
    except paramiko.BadAuthenticationType:
        return _error("Сервер не разрешает вход по открытому ключу.", 5)
    except PartialAuthentication:
        return _error("Сервер требует дополнительную аутентификацию.", 5)
    except paramiko.AuthenticationException as exc:
        if "timeout" in str(exc).lower():
            return _error("Истекло время ожидания аутентификации.", 6)
        if "transport shut down" in str(exc):
            return _error("Соединение прервано при аутентификации.", 6)
        return _error(
            "Сервер не подтвердил вход. Проверьте пользователя и "
            "разрешение на вход с этим клиентским ключом.",
            5,
        )
    except IncompatiblePeer:
        return _error("Не удалось согласовать обязательные алгоритмы SSH.", 6)
    except paramiko.SSHException as exc:
        if (
            isinstance(exc.__context__, TimeoutError)
            or str(exc) == "No existing session"
        ):
            return _error("Тайм-аут или обрыв при установлении SSH-сеанса.", 6)
        return _error("Ошибка протокола SSH или обрыв соединения.", 6)
    except TimeoutError:
        return _error("Истекло время ожидания ответа сервера.", 6)
    except (NoValidConnectionsError, ConnectionRefusedError, socket.gaierror):
        return _error("Сервер недоступен. Проверьте адрес и порт.", 6)
    except (OSError, EOFError):
        return _error("Сетевая ошибка или разрыв соединения.", 6)
    except KeyboardInterrupt:
        return _error("Операция прервана пользователем.", 130)

    logger.info("Команда выполнена. Код 0.")
    return 0
