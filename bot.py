#!/usr/bin/env python3
"""
Telegram Threat Monitor Bot
Читає конфіг з env-змінних (GitHub Actions Secrets) або config.json
"""

import json
import logging
import os
import signal
import sys
from datetime import datetime
from pathlib import Path

from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from analyzer import ThreatAnalyzer
from storage import ThreatStorage

# ── Логування ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    level=logging.INFO,
    handlers=[logging.StreamHandler()],
)
logger = logging.getLogger(__name__)

# ── Конфіг: env > config.json ──────────────────────────────────────────────────
CONFIG_FILE = "config.json"


def load_config() -> dict:
    if os.getenv("BOT_TOKEN"):
        cities_raw = os.getenv("MONITORED_CITIES", "Київ,Харків,Одеса,Дніпро,Запоріжжя")
        config = {
            "bot_token": os.environ["BOT_TOKEN"],
            "output_chat_id": os.environ["OUTPUT_CHAT_ID"],
            "monitored_cities": [c.strip() for c in cities_raw.split(",") if c.strip()],
            "source_chat_ids": [],
            "alert_cooldown_minutes": int(os.getenv("COOLDOWN_MINUTES", "10")),
            "admin_ids": [int(x) for x in os.getenv("ADMIN_IDS", "").split(",") if x.strip()],
        }
        logger.info("Конфіг завантажено з ENV")
        return config

    if not Path(CONFIG_FILE).exists():
        default = {
            "bot_token": "YOUR_BOT_TOKEN",
            "output_chat_id": "YOUR_OUTPUT_CHAT_OR_CHANNEL_ID",
            "monitored_cities": ["Київ", "Харків", "Одеса", "Дніпро", "Запоріжжя"],
            "source_chat_ids": [],
            "alert_cooldown_minutes": 10,
            "admin_ids": [],
        }
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(default, f, ensure_ascii=False, indent=2)
        logger.warning("Створено config.json — заповніть і перезапустіть.")
        sys.exit(1)

    with open(CONFIG_FILE, encoding="utf-8") as f:
        cfg = json.load(f)
    logger.info("Конфіг завантажено з %s", CONFIG_FILE)
    return cfg


CONFIG = load_config()
storage = ThreatStorage("threats.json")
analyzer = ThreatAnalyzer(CONFIG["monitored_cities"])


# ── Хелпери ────────────────────────────────────────────────────────────────────

def is_admin(user_id: int) -> bool:
    return not CONFIG["admin_ids"] or user_id in CONFIG["admin_ids"]


async def send_to_output(app: Application, text: str) -> None:
    try:
        await app.bot.send_message(
            chat_id=CONFIG["output_chat_id"],
            text=text,
            parse_mode="HTML",
        )
    except Exception as e:
        logger.error("Не вдалося надіслати в output_chat: %s", e)


# ── Обробка вхідних повідомлень ────────────────────────────────────────────────

async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not msg.text:
        return

    chat_id    = str(update.effective_chat.id)
    chat_title = update.effective_chat.title or update.effective_chat.username or chat_id

    if CONFIG["source_chat_ids"] and chat_id not in [str(x) for x in CONFIG["source_chat_ids"]]:
        return

    text   = msg.text.strip()
    result = analyzer.analyze(text, chat_title, chat_id)
    if not result:
        return

    city    = result["city"]
    level   = result["level"]
    summary = result["summary"]

    if storage.is_duplicate(city, level, CONFIG["alert_cooldown_minutes"]):
        logger.info("Дублікат %s / %s — пропускаємо", city, level)
        return

    storage.save(city, level, summary, chat_title)

    icons  = {"загроза": "🚨", "відбій": "✅", "оновлення": "ℹ️"}
    icon   = icons.get(level, "📢")
    now    = datetime.now().strftime("%H:%M %d.%m.%Y")

    report = (
        f"{icon} <b>{level.upper()} — {city}</b>\n"
        f"🕐 {now}\n"
        f"📡 Джерело: {chat_title}\n"
        f"─────────────────\n"
        f"{summary}"
    )

    await send_to_output(context.application, report)
    logger.info("Відправлено: %s / %s", city, level)


# ── Команди ────────────────────────────────────────────────────────────────────

async def cmd_start(update: Update, _: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "👁 <b>Threat Monitor Bot</b>\n\n"
        "Стежу за чатами і сповіщаю про загрози.\n\n"
        "<b>Команди:</b>\n"
        "/status — поточний стан по містах\n"
        "/history [місто] — остання активність\n"
        "/cities — список міст\n"
        "/addcity [місто] — додати місто (адмін)\n"
        "/delcity [місто] — видалити місто (адмін)",
        parse_mode="HTML",
    )


async def cmd_status(update: Update, _: ContextTypes.DEFAULT_TYPE) -> None:
    data = storage.latest_per_city()
    if not data:
        await update.message.reply_text("ℹ️ Поки немає зафіксованих подій.")
        return

    icons = {"загроза": "🚨", "відбій": "✅", "оновлення": "ℹ️"}
    lines = ["📊 <b>Поточний стан:</b>\n"]
    for city, entry in sorted(data.items()):
        icon = icons.get(entry["level"], "📢")
        ts   = entry["timestamp"][:16].replace("T", " ")
        lines.append(f"{icon} <b>{city}</b> — {entry['level']} ({ts})")

    await update.message.reply_text("\n".join(lines), parse_mode="HTML")


async def cmd_history(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    city    = " ".join(context.args).strip() if context.args else None
    entries = storage.get_history(city, limit=10)
    if not entries:
        await update.message.reply_text(
            f"Немає записів{' для «' + city + '»' if city else ''}."
        )
        return

    icons = {"загроза": "🚨", "відбій": "✅", "оновлення": "ℹ️"}
    lines = [f"📋 <b>Історія{' — ' + city if city else ''}:</b>\n"]
    for e in entries:
        icon = icons.get(e["level"], "📢")
        ts   = e["timestamp"][:16].replace("T", " ")
        lines.append(
            f"{icon} {ts} | <b>{e['city']}</b> | {e['level']}\n"
            f"   └ {e['summary'][:80]}…"
        )

    await update.message.reply_text("\n".join(lines), parse_mode="HTML")


async def cmd_cities(update: Update, _: ContextTypes.DEFAULT_TYPE) -> None:
    cities = sorted(analyzer.cities)
    await update.message.reply_text(
        "🏙 <b>Моніторяться міста:</b>\n" + "\n".join(f"• {c}" for c in cities),
        parse_mode="HTML",
    )


async def cmd_addcity(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Тільки для адміністраторів.")
        return
    city = " ".join(context.args).strip()
    if not city:
        await update.message.reply_text("Використання: /addcity Назва")
        return
    analyzer.add_city(city)
    await update.message.reply_text(f"✅ «{city}» додано.")


async def cmd_delcity(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Тільки для адміністраторів.")
        return
    city = " ".join(context.args).strip()
    if not city:
        await update.message.reply_text("Використання: /delcity Назва")
        return
    analyzer.remove_city(city)
    await update.message.reply_text(f"🗑 «{city}» видалено.")


# ── Запуск ─────────────────────────────────────────────────────────────────────

def main() -> None:
    app = Application.builder().token(CONFIG["bot_token"]).build()

    app.add_handler(CommandHandler("start",   cmd_start))
    app.add_handler(CommandHandler("status",  cmd_status))
    app.add_handler(CommandHandler("history", cmd_history))
    app.add_handler(CommandHandler("cities",  cmd_cities))
    app.add_handler(CommandHandler("addcity", cmd_addcity))
    app.add_handler(CommandHandler("delcity", cmd_delcity))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))

    logger.info("Бот запущено ✅")
    app.run_polling(
        allowed_updates=Update.ALL_TYPES,
        stop_signals=[signal.SIGINT, signal.SIGTERM],
    )
    logger.info("Бот зупинено — буде перезапущений Actions за розкладом")


if __name__ == "__main__":
    main()
