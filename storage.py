"""
storage.py — Збереження та читання загроз у JSON-файл
"""

import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class ThreatStorage:
    def __init__(self, filepath: str = "threats.json"):
        self.path = Path(filepath)
        self._data: dict = self._load()

    # ── Публічне API ───────────────────────────────────────────────────────────

    def save(self, city: str, level: str, summary: str, source: str) -> None:
        """Зберегти подію."""
        entry = {
            "city": city,
            "level": level,
            "summary": summary,
            "source": source,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
        }
        self._data.setdefault("history", []).append(entry)
        self._data.setdefault("latest", {})[city] = entry
        self._persist()
        logger.debug("Збережено: %s / %s", city, level)

    def is_duplicate(self, city: str, level: str, cooldown_minutes: int) -> bool:
        """
        Перевірити чи не надсилали вже таку саму загрозу для міста
        протягом cooldown_minutes хвилин.
        """
        latest = self._data.get("latest", {}).get(city)
        if not latest:
            return False
        if latest.get("level") != level:
            return False
        try:
            last_time = datetime.fromisoformat(latest["timestamp"])
        except (KeyError, ValueError):
            return False
        return datetime.now() - last_time < timedelta(minutes=cooldown_minutes)

    def latest_per_city(self) -> dict:
        """Повернути останній стан для кожного міста."""
        return dict(self._data.get("latest", {}))

    def get_history(self, city: Optional[str] = None, limit: int = 20) -> list[dict]:
        """Повернути останні N записів, опційно фільтруючи за містом."""
        history: list[dict] = self._data.get("history", [])
        if city:
            city_lower = city.lower()
            history = [
                e for e in history
                if e.get("city", "").lower() == city_lower
            ]
        return list(reversed(history))[:limit]

    # ── Внутрішні методи ───────────────────────────────────────────────────────

    def _load(self) -> dict:
        if self.path.exists():
            try:
                with open(self.path, encoding="utf-8") as f:
                    return json.load(f)
            except json.JSONDecodeError:
                logger.warning("Пошкоджений %s — починаємо з нуля.", self.path)
        return {"history": [], "latest": {}}

    def _persist(self) -> None:
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self._data, f, ensure_ascii=False, indent=2)
