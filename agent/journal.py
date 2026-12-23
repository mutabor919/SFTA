"""Локальный журнал событий SFTA (F08, NF01)."""

import logging
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parents[1] / "logs" / "sfta.log"

logger = logging.getLogger("sfta")
logger.setLevel(logging.INFO)
logger.propagate = False
logger.addHandler(logging.NullHandler())


class _FileHandler(logging.FileHandler):
    """При отказе записи один раз предупреждает и отключает файл до конца команды."""

    def handleError(self, record: logging.LogRecord) -> None:
        self.disable_file()

    def disable_file(self) -> None:
        if self.level > logging.CRITICAL:
            return
        self.setLevel(logging.CRITICAL + 1)
        print(
            "Предупреждение: сбой записи журнала. Часть событий не сохранена.",
            file=sys.stderr,
        )


@contextmanager
def command_log(command: str) -> Iterator[None]:
    try:
        LOG_PATH.parent.mkdir(exist_ok=True)
        handler = _FileHandler(LOG_PATH, mode="a", encoding="utf-8")
    except OSError:
        print(
            "Предупреждение: не удалось открыть logs/sfta.log. "
            "Команда выполняется без журнала.",
            file=sys.stderr,
        )
        yield
        return

    formatter = logging.Formatter(
        f"%(asctime)s %(levelname)s [%(process)d] {command} | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    try:
        yield
    finally:
        logger.removeHandler(handler)
        try:
            handler.close()
        except OSError:
            handler.disable_file()
