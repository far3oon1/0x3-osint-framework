"""Output formatting and export for OSINT results."""

from __future__ import annotations

import csv
import json
from io import StringIO
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.tree import Tree

from .config import Config


class OutputManager:
    """Handles all output formatting: JSON, CSV, table, HTML, PDF."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.console = Console()

    def to_json(self, data: dict[str, Any], indent: int = 2) -> str:
        return json.dumps(data, indent=indent, default=str, ensure_ascii=False)

    def to_csv(self, data: list[dict[str, Any]]) -> str:
        if not data:
            return ""

        output = StringIO()
        writer = csv.DictWriter(output, fieldnames=data[0].keys())
        writer.writeheader()
        writer.writerows(data)
        return output.getvalue()

    def to_table(self, data: list[dict[str, Any]], title: str = "Results") -> Table:
        if not data:
            table = Table(title=title)
            table.add_column("No data")
            return table

        table = Table(title=title, show_header=True, header_style="bold magenta")

        for key in data[0].keys():
            table.add_column(str(key), overflow="fold")

        for row in data:
            table.add_row(*[str(v) for v in row.values()])

        return table

    def to_tree(self, data: dict[str, Any], title: str = "Results") -> Tree:
        tree = Tree(f"[bold]{title}[/bold]")
        self._add_to_tree(tree, data)
        return tree

    def _add_to_tree(self, tree: Tree, data: Any) -> None:
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, (dict, list)):
                    branch = tree.add(f"[cyan]{key}[/cyan]")
                    self._add_to_tree(branch, value)
                else:
                    tree.add(f"[green]{key}[/green]: {value}")
        elif isinstance(data, list):
            for i, item in enumerate(data):
                if isinstance(item, (dict, list)):
                    branch = tree.add(f"[yellow][{i}][/yellow]")
                    self._add_to_tree(branch, item)
                else:
                    tree.add(f"[green][{i}][/green]: {item}")

    def print_rich(self, data: Any, format_type: str = "auto") -> None:
        if format_type == "auto":
            if isinstance(data, list) and data and isinstance(data[0], dict):
                format_type = "table"
            elif isinstance(data, dict):
                format_type = "tree"
            else:
                format_type = "json"

        if format_type == "table" and isinstance(data, list):
            self.console.print(self.to_table(data))
        elif format_type == "tree" and isinstance(data, dict):
            self.console.print(self.to_tree(data))
        elif format_type == "json":
            self.console.print_json(self.to_json(data))
        else:
            self.console.print(data)
