"""
analyzer.py — Аналізатор загроз у текстових повідомленнях
"""

import re
from typing import Optional

# ── Ключові слова ──────────────────────────────────────────────────────────────

THREAT_KEYWORDS = [
    # Повітряні загрози
    "повітряна тривога", "тривога", "ракета", "ракети", "обстріл", "удар",
    "вибух", "вибухи", "бпла", "дрон", "дрони", "шахед", "шахеди",
    "загроза", "небезпека", "балістика", "балістична", "крилата",
    "прильоти", "приліт", "атака", "атаки", "пуск", "пуски",
    "f-16", "винищувач", "перехоплення", "мiг",
    # Наземні
    "обстрілюють", "стріляють", "артилерія", "міномет", "снаряд",
    "танк", "колона", "наступ", "прорив", "окупант",
    # Хімічні/інші
    "хімічна", "радіація", "нбх",
    # Терміновість
    "увага", "терміново", "негайно", "всім",
]

ALL_CLEAR_KEYWORDS = [
    "відбій", "відбій тривоги", "тривога відбій", "все спокійно",
    "небезпека минула", "загроза минула", "відновлено рух",
    "відновлено роботу", "ситуація нормалізувалась",
]

UPDATE_KEYWORDS = [
    "оновлення", "уточнення", "деталі", "подробиці", "зафіксовано",
    "підтверджено", "повідомляють", "за даними", "інформація",
]

# Мінімальна кількість слів у повідомленні щоб вважати його інформативним
MIN_WORDS = 4


class ThreatAnalyzer:
    def __init__(self, cities: list[str]):
        self.cities: set[str] = set(c.strip() for c in cities if c.strip())

    # ── Публічне API ───────────────────────────────────────────────────────────

    def analyze(self, text: str, chat_title: str, chat_id: str) -> Optional[dict]:
        """
        Повертає dict з {city, level, summary} або None якщо нерелевантне.
        """
        if len(text.split()) < MIN_WORDS:
            return None

        text_lower = text.lower()

        city = self._find_city(text_lower)
        if not city:
            return None

        level = self._detect_level(text_lower)
        summary = self._extract_summary(text)

        return {"city": city, "level": level, "summary": summary}

    def add_city(self, city: str) -> None:
        self.cities.add(city.strip())

    def remove_city(self, city: str) -> None:
        self.cities.discard(city.strip())

    # ── Внутрішні методи ───────────────────────────────────────────────────────

    def _find_city(self, text_lower: str) -> Optional[str]:
        """Знайти перше згадане місто зі списку (без урахування відмінків)."""
        for city in self.cities:
            # Проста перевірка: чи є основа назви міста у тексті
            base = city.lower()[:5]  # перші 5 символів покривають більшість відмінків
            if base and base in text_lower:
                return city
        return None

    def _detect_level(self, text_lower: str) -> str:
        """Визначити рівень повідомлення: загроза / відбій / оновлення."""
        for kw in ALL_CLEAR_KEYWORDS:
            if kw in text_lower:
                return "відбій"

        threat_hits = sum(1 for kw in THREAT_KEYWORDS if kw in text_lower)
        if threat_hits >= 1:
            return "загроза"

        for kw in UPDATE_KEYWORDS:
            if kw in text_lower:
                return "оновлення"

        return "оновлення"

    def _extract_summary(self, text: str) -> str:
        """Витягнути стислу суть: перші 2 речення, не більше 300 символів."""
        # Розбити на речення
        sentences = re.split(r"(?<=[.!?])\s+", text.strip())
        summary = " ".join(sentences[:2])
        if len(summary) > 300:
            summary = summary[:297] + "…"
        return summary
