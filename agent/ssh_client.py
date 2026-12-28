"""Строгая проверка сервера и единственный способ входа (F02, F03)."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from struct import error as StructError

import paramiko
from paramiko.hostkeys import InvalidHostKey

from .config import SSHConfig
from .credentials import MIN_RSA_BITS, load_key
from .journal import logger

CIPHER = "aes256-gcm@openssh.com"
KEY_FORMAT = {"ed25519": "ssh-ed25519", "rsa": "ssh-rsa"}
SIGNATURES = {
    "ed25519": ("ssh-ed25519",),
    "rsa": ("rsa-sha2-512", "rsa-sha2-256"),
}
ECDH = ("ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521")


class TrustError(Exception):
    """Нет пригодной записи доверия для сервера."""


def _describe(key: paramiko.PKey) -> str:
    if isinstance(key, paramiko.RSAKey):
        return f"RSA ({key.get_bits()} бит)"
    return "Ed25519"


def _load_trust(client: paramiko.SSHClient, config: SSHConfig) -> paramiko.PKey:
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

    key_format = KEY_FORMAT[config.host_key_type]
    if not trusted or key_format not in trusted:
        raise TrustError(f"В known_hosts нет ключа {key_format} для этого узла и порта.")

    key = trusted[key_format]
    if isinstance(key, paramiko.RSAKey) and key.get_bits() < MIN_RSA_BITS:
        raise TrustError(f"Ключ RSA сервера должен иметь не менее {MIN_RSA_BITS} бит.")

    # SSHClient отдаёт приоритет первой записи. Оставляем в памяти только выбранную.
    keys.clear()
    keys.add(config.host_key_name, key_format, key)
    return key


class _Transport(paramiko.Transport):
    def __init__(self, sock, config: SSHConfig, **kwargs):
        self.host_signatures = SIGNATURES[config.host_key_type]
        self.client_signatures = SIGNATURES[config.client_key_type]
        super().__init__(sock, **kwargs)

    @property
    def preferred_keys(self) -> tuple[str, ...]:
        # Paramiko 5.1.0 автоматически дописывает сертификаты после фильтрации
        # disabled_algorithms. Разрешаем только явно заданные обычные ключи.
        return tuple(k for k in super().preferred_keys if k in self.host_signatures)

    @property
    def preferred_pubkeys(self) -> tuple[str, ...]:
        # Подписи клиента согласуются отдельно от подписи хоста.
        return tuple(k for k in super().preferred_pubkeys if k in self.client_signatures)


def _transport(sock, *, config: SSHConfig, **kwargs) -> paramiko.Transport:
    transport = _Transport(sock, config, **kwargs)
    try:
        options = transport.get_security_options()
        options.ciphers = (CIPHER,)
        options.kex = ECDH
        options.key_types = transport.host_signatures
        if not transport.preferred_keys or not transport.preferred_pubkeys:
            raise ValueError("Нет разрешённых алгоритмов подписи.")
    except ValueError as exc:
        transport.close()
        raise paramiko.SSHException("Недоступен требуемый алгоритм SSH.") from exc
    return transport


class _KeyOnly(paramiko.AuthStrategy):
    """SSHClient вызывает стратегию лишь после сверки ключа хоста."""

    def __init__(
        self,
        config: SSHConfig,
        key: paramiko.PKey,
        trusted: paramiko.PKey,
        report: Callable[[str], None],
    ):
        super().__init__(ssh_config=None)
        self.config = config
        self.key = key
        self.trusted = trusted
        self.report = report

    def _info(self, message: str) -> None:
        logger.info(message)
        self.report(message)

    def authenticate(self, transport: paramiko.Transport) -> None:
        host_key = transport.get_remote_server_key()
        if host_key != self.trusted:
            raise TrustError("Ключ сервера не совпадает с записью known_hosts.")
        if transport.host_key_type not in SIGNATURES[self.config.host_key_type]:
            raise paramiko.SSHException("Недопустимый алгоритм ключа сервера.")
        self._info(
            f"Сервер проверен по known_hosts: {_describe(host_key)}, "
            f"{host_key.fingerprint}."
        )
        self._info(f"Согласованный алгоритм ключа сервера: {transport.host_key_type}.")
        outgoing = transport.local_cipher
        incoming = transport.remote_cipher
        if outgoing != CIPHER or incoming != CIPHER:
            raise paramiko.SSHException("Недопустимый шифр транспорта.")
        self._info(f"Шифр к серверу: {outgoing}. От сервера: {incoming}.")
        self._info("Целостность трафика: GCM (AEAD).")
        self._info("Разрешён только ECDH (NIST P-256, P-384, P-521).")
        self._info(
            f"Ключ клиента: {_describe(self.key)}. Разрешённые подписи: "
            f"{', '.join(transport.preferred_pubkeys)}."
        )
        remaining = transport.auth_publickey(self.config.username, self.key)
        if remaining:
            raise paramiko.ssh_exception.PartialAuthentication(remaining)


@contextmanager
def ssh_session(
    config: SSHConfig, report: Callable[[str], None]
) -> Iterator[paramiko.SSHClient]:
    client = paramiko.SSHClient()
    try:
        trusted = _load_trust(client, config)
        key = load_key(config.private_key, config.client_key_type)
        logger.info("Начало SSH-подключения к %s:%d.", config.host, config.port)
        report(f"Подключение к {config.host}:{config.port}…")
        client.connect(
            hostname=config.host,
            port=config.port,
            timeout=config.connect_timeout,
            banner_timeout=config.banner_timeout,
            auth_timeout=config.auth_timeout,
            channel_timeout=config.connect_timeout,
            disabled_algorithms={"keys": ("ssh-rsa",), "pubkeys": ("ssh-rsa",)},
            transport_factory=partial(_transport, config=config),
            auth_strategy=_KeyOnly(config, key, trusted, report),
        )
        transport = client.get_transport()
        if transport is None or not transport.is_authenticated():
            raise paramiko.AuthenticationException("Incomplete authentication")
        authenticated = "Аутентификация клиента по ключу успешна."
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
