"""Registry of tool specifications.

A tool only builds argv and (optionally) parses output. It never runs a shell
and never decides scope: the worker checks scope before invoking a tool and
each parser re-checks discovered targets before storing them.
"""

from dataclasses import dataclass
from typing import Callable

from sqlalchemy.orm import Session

from app.models import Job


class ToolPreconditionError(RuntimeError):
    """The tool must not run for this target (e.g. not a WordPress site)."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    argv: Callable[[Job], list[str]]
    parse: Callable[[Session, Job, str], None] | None = None
    stdin: Callable[[Job], str] | None = None
    precondition: Callable[[Session, Job], None] | None = None
    requires_scope: bool = True
    redact_logs: bool = False


def default_tools() -> dict[str, ToolSpec]:
    from app.jobs import scanners

    return scanners.default_tools()
