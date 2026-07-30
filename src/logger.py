"""
Centralized Logging Utility
============================
Provides a single-call setup for consistent logging across all modules.
Supports:
- File handler → logs/app.log (with rotation)
- Stream handler → stdout with color-coded levels (via rich if available)
- Configurable log level
"""

import logging
import logging.handlers
import os
import sys
from pathlib import Path

# Optional rich pretty logging
try:
    from rich.logging import RichHandler
    _RICH_AVAILABLE = True
except ImportError:
    _RICH_AVAILABLE = False

_LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
_DEFAULT_LOG_FILE = _LOG_DIR / "app.log"
_MAX_BYTES = 10 * 1024 * 1024   # 10 MB per log file
_BACKUP_COUNT = 5


def setup_logger(
    name: str = "red_team_scanner",
    log_level: str = "INFO",
    log_file: str | None = None,
) -> logging.Logger:
    """
    Configure and return a named logger instance.

    Args:
        name:      Logger name (default: 'red_team_scanner').
        log_level: One of DEBUG | INFO | WARNING | ERROR | CRITICAL.
        log_file:  Path to log file. Defaults to logs/app.log.

    Returns:
        Configured logging.Logger instance.
    """
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    logger = logging.getLogger(name)

    # Avoid duplicate handlers on repeated calls
    if logger.handlers:
        return logger

    logger.setLevel(numeric_level)

    # ── File Handler (rotating) ──────────────────────────────────────
    _LOG_DIR.mkdir(parents=True, exist_ok=True)
    file_path = Path(log_file) if log_file else _DEFAULT_LOG_FILE

    file_formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = logging.handlers.RotatingFileHandler(
        filename=file_path,
        maxBytes=_MAX_BYTES,
        backupCount=_BACKUP_COUNT,
        encoding="utf-8",
    )
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    # ── Stream Handler (stdout) ──────────────────────────────────────
    if _RICH_AVAILABLE:
        stream_handler = RichHandler(
            rich_tracebacks=True,
            show_path=False,
            markup=True,
        )
        stream_formatter = logging.Formatter("%(message)s", datefmt="[%X]")
    else:
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%H:%M:%S",
        )

    stream_handler.setLevel(numeric_level)
    stream_handler.setFormatter(stream_formatter)
    logger.addHandler(stream_handler)

    logger.propagate = False
    return logger


def get_logger(name: str = "red_team_scanner") -> logging.Logger:
    """
    Retrieve an existing logger by name without reconfiguring it.
    Call setup_logger() first to initialise the root logger.
    """
    return logging.getLogger(name)
