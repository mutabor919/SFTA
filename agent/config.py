"""Чтение и проверка параметров подключения (F01)."""

import ipaddress
import re
import tomllib
from dataclasses import MISSING, dataclass, fields
from pathlib import Path


class ConfigError(Exception):
    """Конфигурация недоступна или содержит недопустимые параметры."""


@dataclass(frozen=True)
class SSHConfig:
    host: str
    port: int
    username: str
    private_key: Path
    known_hosts: Path
    connect_timeout: float
    banner_timeout: float
    auth_timeout: float
    client_key_type: str = "ed25519"
    host_key_type: str = "ed25519"

    @property
    def host_key_name(self) -> str:
        return self.host if self.port == 22 else f"[{self.host}]:{self.port}"


def _text(options: dict, name: str) -> str:
    value = options[name]
    if not isinstance(value, str) or not value.isprintable() or not value.strip():
        raise ConfigError(f"Поле {name} должно содержать непустую строку.")
    return value.strip()


def _host(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        if (
            len(value) > 253
            or re.fullmatch(r"[0-9.]+", value)
            or not all(re.fullmatch(label, part) for part in value.split("."))
        ):
            raise ConfigError("Укажите IP-адрес или имя узла без порта в host.")
    return value


def _timeout(options: dict, name: str) -> float:
    value = options[name]
    if type(value) not in (int, float) or not 0 < value <= 3600:
        raise ConfigError(f"Поле {name} должно быть числом от 0 (исключая) до 3600 с.")
    return float(value)


def load_config(path: Path) -> SSHConfig:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except OSError as exc:
        raise ConfigError("Не удалось открыть файл конфигурации.") from exc
    except (ValueError, RecursionError) as exc:
        raise ConfigError("Проверьте синтаксис TOML и кодировку UTF-8.") from exc

    options = data.get("ssh")
    if set(data) != {"ssh"} or not isinstance(options, dict):
        raise ConfigError("Ожидается единственная секция [ssh].")
    allowed = {field.name for field in fields(SSHConfig)}
    required = {field.name for field in fields(SSHConfig) if field.default is MISSING}
    missing = required.difference(options)
    if missing:
        raise ConfigError("Отсутствуют поля: " + ", ".join(sorted(missing)))
    if set(options) - allowed:
        raise ConfigError("Лишние поля в [ssh]. Сверьтесь с config.example.toml.")

    for name in ("client_key_type", "host_key_type"):
        if name in options and options[name] not in ("ed25519", "rsa"):
            raise ConfigError(f"Поле {name} должно быть ed25519 или rsa.")

    port = options["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ConfigError("Порт должен быть целым числом от 1 до 65535.")

    try:
        private_key = path.parent / Path(_text(options, "private_key")).expanduser()
        known_hosts = path.parent / Path(_text(options, "known_hosts")).expanduser()
    except RuntimeError as exc:
        raise ConfigError("Не удалось раскрыть домашний каталог в пути.") from exc

    return SSHConfig(
        host=_host(_text(options, "host")),
        port=port,
        username=_text(options, "username"),
        private_key=private_key,
        known_hosts=known_hosts,
        connect_timeout=_timeout(options, "connect_timeout"),
        banner_timeout=_timeout(options, "banner_timeout"),
        auth_timeout=_timeout(options, "auth_timeout"),
        client_key_type=options.get("client_key_type", SSHConfig.client_key_type),
        host_key_type=options.get("host_key_type", SSHConfig.host_key_type),
    )
