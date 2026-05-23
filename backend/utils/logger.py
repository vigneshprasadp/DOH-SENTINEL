"""
utils/logger.py

Provides enterprise-grade logging using the `rich` library for DoH Sentinel.
Supports colorized console output and configurable log levels.
"""

import logging
from rich.logging import RichHandler
from rich.console import Console

def setup_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """
    Creates and configures a rich-enabled logger.
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.setLevel(level)
        console = Console()
        handler = RichHandler(console=console, rich_tracebacks=True, show_time=True, show_path=False)
        formatter = logging.Formatter("%(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
    return logger
