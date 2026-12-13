"""Real-Time Dark SOC Dashboard web package with lazy exports."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aishield.web.app import DashboardBackend, create_dashboard_app

_APP_EXPORTS = frozenset({"DashboardBackend", "create_dashboard_app"})


def __getattr__(name: str) -> Any:
    if name in _APP_EXPORTS:
        module = importlib.import_module("aishield.web.app")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["DashboardBackend", "create_dashboard_app"]
