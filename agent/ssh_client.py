"""Строгая проверка сервера и единственный способ входа (F02, F03)."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from struct import error as StructError

import paramiko
from paramiko.hostkeys import InvalidHostKey

from .config import SSHConfig
from .credentials import load_key
from .journal import logger

CIPHER = "aes256-gcm@openssh.com"
HOST_KEY = "ssh-ed25519"
ECDH = ("ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521")


class TrustError(Exception):
    """Нет пригодной записи доверия для сервера."""


def _load_trust(client: paramiko.SSHClient, config: SSHConfig) -> None:
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.load_host_keys(str(config.known_hosts))
        keys = client.get_host_keys()
        trusted = keys.lookup(config.host_key_name)
    except OSError as exc:
        raise TrustError("Не удалось открыть known_hosts.") from exc
    except (
        InvalidHostKey,
        paramiko.SSHException,
        ValueError,
        AssertionError,
        StructError,
        IndexError,
    ) as exc:
        raise TrustError("Повреждён файл known_hosts.") from exc

    if not trusted or HOST_KEY not in trusted:
        raise TrustError("В known_hosts нет доверенного ключа Ed25519 для этого узла.")

    # SSHClient ставит первый известный тип ключа в начало списка при connect.
    # Оставляем в памяти этого клиента только разрешённую запись стенда.
    key = trusted[HOST_KEY]
    keys.clear()
    keys.add(config.host_key_name, HOST_KEY, key)


def _transport(sock, **kwargs) -> paramiko.Transport:
    transport = paramiko.Transport(sock, **kwargs)
    try:
        options = transport.get_security_options()
        options.ciphers = (CIPHER,)
        options.kex = ECDH
        options.key_types = (HOST_KEY,)
    except ValueError as exc:
        transport.close()
        raise paramiko.SSHException("Недоступен требуемый алгоритм SSH.") from exc
    return transport


class _KeyOnly(paramiko.AuthStrategy):
    """SSHClient вызывает стратегию лишь после сверки ключа хоста."""

    def __init__(
        self, username: str, key: paramiko.Ed25519Key, report: Callable[[str], None]
    ):
        super().__init__(ssh_config=None)
        self.username = username
        self.key = key
        self.report = report

    def authenticate(self, transport: paramiko.Transport) -> None:
        host_key = transport.get_remote_server_key()
        if host_key.get_name() != HOST_KEY:
            raise TrustError("Недопустимый тип ключа сервера.")
        verified = (
            f"Сервер проверен по known_hosts: {host_key.get_name()} "
            f"{host_key.fingerprint}"
        )
        logger.info(verified)
        self.report(verified)
        outgoing = transport.local_cipher
        incoming = transport.remote_cipher
        if outgoing != CIPHER or incoming != CIPHER:
            raise paramiko.SSHException("Недопустимый шифр транспорта.")
        logger.info(
            "Шифр к серверу: %s. От сервера: %s. Целостность: GCM (AEAD). "
            "Точный вариант KEX недоступен через API.",
            outgoing, incoming,
        )
        self.report(f"Шифр к серверу: {outgoing}. От сервера: {incoming}.")
        self.report("Целостность трафика: GCM (AEAD).")
        self.report("Разрешён только ECDH. Точный вариант KEX недоступен через API.")
        self.report("Аутентификация клиентским ключом Ed25519…")
        remaining = transport.auth_publickey(self.username, self.key)
        if remaining:
            raise paramiko.ssh_exception.PartialAuthentication(remaining)


@contextmanager
def ssh_session(
    config: SSHConfig, report: Callable[[str], None]
) -> Iterator[paramiko.SSHClient]:
    client = paramiko.SSHClient()
    try:
        _load_trust(client, config)
        key = load_key(config.private_key)
        logger.info("Начало SSH-подключения к %s:%d.", config.host, config.port)
        report(f"Подключение к {config.host}:{config.port}…")
        client.connect(
            hostname=config.host,
            port=config.port,
            timeout=config.connect_timeout,
            banner_timeout=config.banner_timeout,
            auth_timeout=config.auth_timeout,
            channel_timeout=config.connect_timeout,
            transport_factory=_transport,
            auth_strategy=_KeyOnly(config.username, key, report),
        )
        transport = client.get_transport()
        if transport is None or not transport.is_authenticated():
            raise paramiko.AuthenticationException("Incomplete authentication")
        authenticated = f"Аутентификация успешна. Подпись клиента: {key.get_name()}."
        logger.info(authenticated)
        report(authenticated)
        yield client
    finally:
        had_transport = client.get_transport() is not None
        client.close()
        if had_transport:
            logger.info("SSH-соединение закрыто.")


def check_connection(config: SSHConfig, report: Callable[[str], None]) -> None:
    with ssh_session(config, report):
        pass
    report("Проверка завершена. SSH-соединение закрыто.")
