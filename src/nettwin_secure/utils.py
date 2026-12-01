"""
NetTwin Secure - Terminal Formatting and Printing Utilities
Small, consistent helpers for clean console output (ASCII only, no GUI needed).
"""

from typing import Any, Iterable, List, Sequence, Tuple
from tabulate import tabulate

WIDTH = 70


def print_banner():
    print("=" * WIDTH)
    print("NETTWIN SECURE".center(WIDTH))
    print("ML-Powered Network Security Configuration".center(WIDTH))
    print("=" * WIDTH)


def print_section(title: str):
    print(f"\n{title.upper()}")
    print("-" * WIDTH)


def print_step(number: int, total: int, title: str):
    print(f"\n[{number}/{total}] {title}")


def print_success(message: str):
    print(f"  [ OK ] {message}")


def print_warning(message: str):
    print(f"  [WARN] {message}")


def print_error(message: str):
    print(f"  [FAIL] {message}")


def print_info(message: str):
    stripped = message.lstrip("\n")
    print("\n" * (len(message) - len(stripped)) + f"  {stripped}")


def print_kv(rows: Iterable[Tuple[str, Any]], indent: int = 2):
    """Print aligned 'Label: value' lines."""
    rows = list(rows)
    if not rows:
        return
    pad = max(len(label) for label, _ in rows) + 1
    for label, value in rows:
        print(f"{' ' * indent}{(label + ':').ljust(pad)} {value}")


def truncate(text: Any, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def format_table(data: List[Sequence[Any]], headers: List[str]) -> str:
    """Compact table: header + rule, no per-row separators."""
    return tabulate(data, headers=headers, tablefmt="simple")


def print_table(data: List[Sequence[Any]], headers: List[str], indent: int = 2):
    text = format_table(data, headers)
    pad = " " * indent
    print("\n".join(pad + line for line in text.splitlines()))
