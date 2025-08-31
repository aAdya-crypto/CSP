"""Logging utilities for WebSec Scanner."""

import logging
import sys
from typing import Optional

from rich.console import Console
from rich.logging import RichHandler
from rich.theme import Theme


class ScannerLogger:
    """Custom logger for WebSec Scanner."""
    
    def __init__(self, name: str = "websec_scanner", level: int = logging.INFO):
        """Initialize the logger.
        
        Args:
            name: Logger name
            level: Logging level
        """
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        
        # Create rich console
        self.console = Console(theme=Theme({
            "info": "cyan",
            "warning": "yellow",
            "error": "red",
            "critical": "red bold",
            "success": "green",
            "scan": "blue",
            "finding": "magenta"
        }))
        
        # Add rich handler if no handlers exist
        if not self.logger.handlers:
            rich_handler = RichHandler(
                console=self.console,
                show_time=True,
                show_path=False,
                markup=True
            )
            rich_handler.setFormatter(logging.Formatter(
                fmt="%(message)s",
                datefmt="[%X]"
            ))
            self.logger.addHandler(rich_handler)
    
    def info(self, message: str) -> None:
        """Log info message."""
        self.logger.info(message)
    
    def warning(self, message: str) -> None:
        """Log warning message."""
        self.logger.warning(message)
    
    def error(self, message: str) -> None:
        """Log error message."""
        self.logger.error(message)
    
    def critical(self, message: str) -> None:
        """Log critical message."""
        self.logger.critical(message)
    
    def debug(self, message: str) -> None:
        """Log debug message."""
        self.logger.debug(message)
    
    def success(self, message: str) -> None:
        """Log success message."""
        self.console.print(f"✅ {message}", style="success")
    
    def scan_start(self, url: str) -> None:
        """Log scan start message."""
        self.console.print(f"🔍 Starting scan of: {url}", style="scan")
    
    def scan_progress(self, current: int, total: int, url: str) -> None:
        """Log scan progress."""
        self.console.print(f"📊 Progress: {current}/{total} - {url}", style="scan")
    
    def finding(self, severity: str, message: str) -> None:
        """Log security finding."""
        severity_icons = {
            "Critical": "🚨",
            "High": "🔴",
            "Medium": "🟠",
            "Low": "🟡",
            "Info": "🔵"
        }
        icon = severity_icons.get(severity, "🔍")
        self.console.print(f"{icon} {severity}: {message}", style="finding")
    
    def banner(self, message: str) -> None:
        """Display banner message."""
        self.console.print(f"\n{'='*60}", style="bold blue")
        self.console.print(f" {message}", style="bold blue")
        self.console.print(f"{'='*60}\n", style="bold blue")
    
    def section(self, title: str) -> None:
        """Display section header."""
        self.console.print(f"\n--- {title} ---", style="bold cyan")
    
    def table(self, data: list, headers: list) -> None:
        """Display data in table format."""
        from rich.table import Table
        
        table = Table()
        for header in headers:
            table.add_column(header)
        
        for row in data:
            table.add_row(*[str(cell) for cell in row])
        
        self.console.print(table)
    
    def tree(self, data: dict, title: str = "Results") -> None:
        """Display data in tree format."""
        from rich.tree import Tree
        
        tree = Tree(f"[bold blue]{title}")
        self._build_tree(tree, data)
        self.console.print(tree)
    
    def _build_tree(self, tree: any, data: any, max_depth: int = 3, current_depth: int = 0) -> None:
        """Recursively build tree structure."""
        if current_depth >= max_depth:
            return
        
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, (dict, list)) and value:
                    branch = tree.add(f"[cyan]{key}[/cyan]")
                    self._build_tree(branch, value, max_depth, current_depth + 1)
                else:
                    tree.add(f"[cyan]{key}[/cyan]: [white]{value}[/white]")
        elif isinstance(data, list):
            for i, item in enumerate(data):
                if isinstance(item, (dict, list)) and item:
                    branch = tree.add(f"[yellow][{i}][/yellow]")
                    self._build_tree(branch, item, max_depth, current_depth + 1)
                else:
                    tree.add(f"[yellow][{i}][/yellow]: [white]{item}[/white]")


def setup_logging(
    level: str = "INFO",
    log_file: Optional[str] = None,
    console_output: bool = True
) -> ScannerLogger:
    """Setup logging configuration.
    
    Args:
        level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Optional log file path
        console_output: Whether to output to console
        
    Returns:
        Configured logger instance
    """
    # Convert string level to logging constant
    level_map = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL
    }
    
    log_level = level_map.get(level.upper(), logging.INFO)
    
    # Create logger
    logger = ScannerLogger(level=log_level)
    
    # Add file handler if specified
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(log_level)
        file_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        file_handler.setFormatter(file_formatter)
        logger.logger.addHandler(file_handler)
    
    # Disable console output if requested
    if not console_output:
        for handler in logger.logger.handlers:
            if isinstance(handler, RichHandler):
                logger.logger.removeHandler(handler)
    
    return logger


def get_logger(name: str = "websec_scanner") -> ScannerLogger:
    """Get a logger instance.
    
    Args:
        name: Logger name
        
    Returns:
        Logger instance
    """
    return ScannerLogger(name)


# Global logger instance
_logger: Optional[ScannerLogger] = None


def get_global_logger() -> ScannerLogger:
    """Get the global logger instance.
    
    Returns:
        Global logger instance
    """
    global _logger
    if _logger is None:
        _logger = setup_logging()
    return _logger


def set_global_logger(logger: ScannerLogger) -> None:
    """Set the global logger instance.
    
    Args:
        logger: Logger instance to set as global
    """
    global _logger
    _logger = logger
