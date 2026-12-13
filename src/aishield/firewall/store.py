"""Persistent rule-ownership and TTL state store surviving service restarts."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from aishield.firewall.models import ActiveRule


class RuleStateStore:
    """Thread-safe atomic JSON persistence for AIShield-owned firewall rules."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._rules: dict[str, ActiveRule] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for rule_id, item in raw.items():
                    self._rules[rule_id] = ActiveRule(**item)
        except (OSError, ValueError):
            self._rules = {}

    def _persist_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        data = {rid: rule.model_dump() for rid, rule in self._rules.items()}
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def upsert(self, rule: ActiveRule) -> None:
        with self._lock:
            self._rules[rule.rule_id] = rule
            self._persist_locked()

    def remove(self, rule_id: str) -> ActiveRule | None:
        with self._lock:
            removed = self._rules.pop(rule_id, None)
            if removed is not None:
                self._persist_locked()
            return removed

    def get(self, rule_id: str) -> ActiveRule | None:
        with self._lock:
            rule = self._rules.get(rule_id)
            return rule.model_copy(deep=True) if rule else None

    def list_all(self) -> list[ActiveRule]:
        with self._lock:
            return [r.model_copy(deep=True) for r in self._rules.values()]

    def find_expired(self, now: float | None = None) -> list[ActiveRule]:
        ts = now if now is not None else time.time()
        with self._lock:
            return [
                r.model_copy(deep=True)
                for r in self._rules.values()
                if r.expires_at is not None and r.expires_at <= ts
            ]

    def clear(self) -> int:
        with self._lock:
            count = len(self._rules)
            self._rules.clear()
            self._persist_locked()
            return count
