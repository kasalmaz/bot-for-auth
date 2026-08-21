#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================================
             ASTARIUS CLIENT — LICENSING & AUTHENTICATION SERVER
=============================================================================
Author: Astarius Dev Team
Version: 1.4
"""

import os
import sys
import json
import time
import sqlite3
import secrets
import threading
import urllib.request
import urllib.parse
from datetime import datetime, timedelta
from http.server import HTTPServer, BaseHTTPRequestHandler

# =============================================================================
#                             CONFIGURATION
# =============================================================================

BOT_TOKEN = "8885870993:AAHv6LGMfjRo_v1ZjG4B8fhhBHwiHRNjzS8"
ADMIN_IDS = [410512963, 6818722311]
PORT = int(os.environ.get("PORT", 8080))

# Persistent storage detection (Amvera / Docker volume / Local)
if os.path.exists("/data") and os.path.isdir("/data"):
    DATA_DIR = "/data"
else:
    DATA_DIR = os.path.dirname(os.path.abspath(__file__))

DB_FILE = os.path.join(DATA_DIR, "astarius_auth.db")

# =============================================================================
#                             DATABASE SETUP
# =============================================================================

def get_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_code TEXT UNIQUE NOT NULL,
                duration_days INTEGER NOT NULL,
                is_lifetime BOOLEAN NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NULL,
                hwid TEXT NULL,
                is_banned BOOLEAN NOT NULL DEFAULT 0,
                ban_reason TEXT NULL,
                user_note TEXT NULL,
                last_ip TEXT NULL,
                last_login TIMESTAMP NULL
            )
        """)
        conn.commit()

init_db()

# =============================================================================
#                         KEY GENERATION & HELPERS
# =============================================================================

def generate_key_code():
    parts = [secrets.token_hex(2).upper() for _ in range(4)]
    return f"AST-{parts[0]}-{parts[1]}-{parts[2]}-{parts[3]}"

def create_license_key(days: int, note: str = "") -> str:
    key_code = generate_key_code()
    is_lifetime = 1 if days < 0 else 0
    with get_db() as conn:
        conn.execute("""
            INSERT INTO keys (key_code, duration_days, is_lifetime, user_note)
            VALUES (?, ?, ?, ?)
        """, (key_code, days, is_lifetime, note))
        conn.commit()
    return key_code

# =============================================================================
#                         HTTP REST API HANDLER
# =============================================================================

class AuthHTTPHandler(BaseHTTPRequestHandler):

    def send_json(self, status_code: int, data: dict):
        response = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, User-Agent")
        self.end_headers()
        self.wfile.write(response)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, User-Agent")
        self.end_headers()

    def do_GET(self):
        if self.path in ("/", "/health", "/api/v1/health"):
            self.send_json(200, {
                "status": "online",
                "service": "Astarius Auth Server",
                "version": "1.4",
                "storage": DB_FILE
            })
        else:
            self.send_json(404, {"status": "error", "message": "Endpoint not found"})

    def do_POST(self):
        if self.path == "/api/v1/auth":
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length).decode("utf-8")
                req_data = json.loads(body)
            except Exception as e:
                self.send_json(400, {"status": "error", "message": "Invalid JSON request"})
                return

            key_code = req_data.get("key", "").strip()
            client_hwid = req_data.get("hwid", "").strip()
            client_version = req_data.get("version", "1.4")
            client_ip = self.client_address[0]

            if not key_code or not client_hwid:
                self.send_json(400, {"status": "error", "message": "Key and HWID are required"})
                return

            with get_db() as conn:
                row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
                if not row:
                    self.send_json(401, {
                        "status": "error",
                        "code": "INVALID_KEY",
                        "message": "Лицензионный ключ не существует!"
                    })
                    return

                if row["is_banned"]:
                    reason = row["ban_reason"] or "Нарушение правил"
                    self.send_json(403, {
                        "status": "error",
                        "code": "BANNED",
                        "message": f"Лицензия заблокирована! Причина: {reason}"
                    })
                    return

                now = datetime.utcnow()

                # First activation (HWID binding)
                if not row["hwid"]:
                    if row["is_lifetime"]:
                        expires_at = None
                    else:
                        expires_at = now + timedelta(days=row["duration_days"])
                    
                    conn.execute("""
                        UPDATE keys 
                        SET hwid = ?, expires_at = ?, last_ip = ?, last_login = ?
                        WHERE id = ?
                    """, (client_hwid, expires_at, client_ip, now, row["id"]))
                    conn.commit()

                    # Notify admins in Telegram
                    tg_notify_admins(f"🎉 <b>Первая активация ключа!</b>\n"
                                     f"🔑 Ключ: <code>{key_code}</code>\n"
                                     f"🖥️ HWID: <code>{client_hwid[:16]}...</code>\n"
                                     f"👤 Заметка: {row['user_note'] or 'Не указано'}\n"
                                     f"⏳ Срок: {'Навсегда' if row['is_lifetime'] else str(row['duration_days']) + ' дней'}")

                    self.send_json(200, {
                        "status": "success",
                        "is_lifetime": bool(row["is_lifetime"]),
                        "expires_at": expires_at.isoformat() if expires_at else None,
                        "days_left": -1 if row["is_lifetime"] else row["duration_days"],
                        "message": "Ключ успешно активирован и привязан к вашему ПК!"
                    })
                    return

                # Check HWID Match
                if row["hwid"] != client_hwid:
                    self.send_json(403, {
                        "status": "error",
                        "code": "HWID_MISMATCH",
                        "message": "Этот ключ привязан к другому компьютеру! Запросите сброс HWID в поддержке."
                    })
                    return

                # Check Expiration
                if not row["is_lifetime"] and row["expires_at"]:
                    try:
                        exp_dt = datetime.fromisoformat(row["expires_at"])
                    except Exception:
                        exp_dt = datetime.strptime(row["expires_at"], "%Y-%m-%d %H:%M:%S.%f")

                    if now > exp_dt:
                        self.send_json(403, {
                            "status": "error",
                            "code": "EXPIRED",
                            "message": "Срок действия вашей подписки истек! Продлите в Telegram."
                        })
                        return

                    days_left = max(0, (exp_dt - now).days)
                else:
                    days_left = -1

                # Update login info
                conn.execute("UPDATE keys SET last_ip = ?, last_login = ? WHERE id = ?",
                             (client_ip, now, row["id"]))
                conn.commit()

                self.send_json(200, {
                    "status": "success",
                    "is_lifetime": bool(row["is_lifetime"]),
                    "expires_at": row["expires_at"],
                    "days_left": days_left,
                    "message": "Авторизация успешна!"
                })
        else:
            self.send_json(404, {"status": "error", "message": "Unknown endpoint"})

# =============================================================================
#                         TELEGRAM BOT IMPLEMENTATION
# =============================================================================

def tg_api_call(method: str, payload: dict):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"[!] Telegram API error ({method}): {e}")
        return None

def tg_send_message(chat_id: int, text: str, reply_markup=None):
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML"
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup
    return tg_api_call("sendMessage", payload)

def tg_send_document(chat_id: int, file_path: str, caption: str = ""):
    try:
        boundary = "----WebKitFormBoundary" + secrets.token_hex(8)
        filename = os.path.basename(file_path)
        with open(file_path, "rb") as f:
            file_bytes = f.read()

        body = bytearray()
        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(f'Content-Disposition: form-data; name="chat_id"\r\n\r\n{chat_id}\r\n'.encode("utf-8"))
        
        if caption:
            body.extend(f"--{boundary}\r\n".encode("utf-8"))
            body.extend(f'Content-Disposition: form-data; name="caption"\r\n\r\n{caption}\r\n'.encode("utf-8"))

        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(f'Content-Disposition: form-data; name="document"; filename="{filename}"\r\n'.encode("utf-8"))
        body.extend(b"Content-Type: application/octet-stream\r\n\r\n")
        body.extend(file_bytes)
        body.extend(f"\r\n--{boundary}--\r\n".encode("utf-8"))

        url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendDocument"
        req = urllib.request.Request(url, data=bytes(body), headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"
        })
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"[!] Error sending document: {e}")
        return None

def tg_notify_admins(text: str):
    for aid in ADMIN_IDS:
        tg_send_message(aid, text)

def build_main_keyboard():
    return {
        "inline_keyboard": [
            [
                {"text": "➕ Ключ 30 дней", "callback_data": "gen_30"},
                {"text": "➕ Ключ 90 дней", "callback_data": "gen_90"}
            ],
            [
                {"text": "👑 Ключ Навсегда (Lifetime)", "callback_data": "gen_life"}
            ],
            [
                {"text": "📊 Статистика", "callback_data": "stats"},
                {"text": "📋 Список лицензий", "callback_data": "list_keys"}
            ],
            [
                {"text": "💾 Скачать бэкап базы данных", "callback_data": "backup_db"}
            ]
        ]
    }

def handle_tg_message(msg: dict):
    from_user = msg.get("from", {})
    user_id = from_user.get("id")
    chat_id = msg.get("chat", {}).get("id")
    text = msg.get("text", "").strip()

    if user_id not in ADMIN_IDS:
        tg_send_message(chat_id, "⛔ <b>Доступ запрещен.</b> Вы не являетесь администратором.")
        return

    if text == "/start" or text == "/menu":
        welcome_text = (
            "👑 <b>Панель управления Astarius Client v1.4</b>\n\n"
            "Здесь вы можете генерировать лицензионные ключи, управлять привязкой к железу (HWID) и скачивать бэкап базы данных.\n\n"
            "<b>Быстрые команды:</b>\n"
            "• <code>/gen 30 @username</code> — создать ключ на 30 дней\n"
            "• <code>/gen 90 @username</code> — создать ключ на 90 дней\n"
            "• <code>/gen lifetime @username</code> — создать вечный ключ\n"
            "• <code>/resethwid AST-XXXX...</code> — сбросить привязку HWID\n"
            "• <code>/ban AST-XXXX... Причина</code> — заблокировать ключ\n"
            "• <code>/unban AST-XXXX...</code> — разблокировать ключ\n"
            "• <code>/info AST-XXXX...</code> — подробная инфа о ключе\n"
            "• <code>/stats</code> — общая статистика продаж\n"
            "• <code>/backup</code> — скачать файл базы данных"
        )
        tg_send_message(chat_id, welcome_text, reply_markup=build_main_keyboard())

    elif text.startswith("/gen"):
        parts = text.split(maxsplit=2)
        if len(parts) < 2:
            tg_send_message(chat_id, "Использование: <code>/gen [дней/lifetime] [заметка/покупатель]</code>")
            return
        
        duration_arg = parts[1].lower()
        note = parts[2] if len(parts) > 2 else ""

        if duration_arg in ("life", "lifetime", "-1", "вечный"):
            days = -1
            dur_title = "👑 <b>Навсегда (Lifetime)</b>"
        else:
            try:
                days = int(duration_arg)
                dur_title = f"⏳ <b>{days} дней</b>"
            except ValueError:
                tg_send_message(chat_id, "❌ Неверное количество дней!")
                return

        key_code = create_license_key(days, note)
        resp_text = (
            f"✅ <b>Лицензионный ключ успешно создан!</b>\n\n"
            f"🔑 Ключ: <code>{key_code}</code> <i>(нажмите чтобы скопировать)</i>\n"
            f"⏳ Срок действия: {dur_title}\n"
            f"👤 Покупатель/Заметка: {note if note else 'Без заметки'}\n"
            f"🖥️ HWID: <i>Ожидает первой активации в игре</i>"
        )
        tg_send_message(chat_id, resp_text)

    elif text.startswith("/resethwid"):
        parts = text.split()
        if len(parts) < 2:
            tg_send_message(chat_id, "Использование: <code>/resethwid AST-XXXX...</code>")
            return
        key_code = parts[1].strip()
        with get_db() as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
            if not row:
                tg_send_message(chat_id, "❌ Ключ не найден!")
                return
            conn.execute("UPDATE keys SET hwid = NULL WHERE id = ?", (row["id"],))
            conn.commit()
        tg_send_message(chat_id, f"🔄 <b>HWID для ключа <code>{key_code}</code> успешно сброшен!</b>\nПокупатель может активировать игру на новом ПК.")

    elif text.startswith("/ban"):
        parts = text.split(maxsplit=2)
        if len(parts) < 2:
            tg_send_message(chat_id, "Использование: <code>/ban AST-XXXX... [причина]</code>")
            return
        key_code = parts[1].strip()
        reason = parts[2] if len(parts) > 2 else "Заблокирован администратором"
        with get_db() as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
            if not row:
                tg_send_message(chat_id, "❌ Ключ не найден!")
                return
            conn.execute("UPDATE keys SET is_banned = 1, ban_reason = ? WHERE id = ?", (reason, row["id"]))
            conn.commit()
        tg_send_message(chat_id, f"🚫 <b>Ключ <code>{key_code}</code> заблокирован!</b>\nПричина: {reason}")

    elif text.startswith("/unban"):
        parts = text.split()
        if len(parts) < 2:
            tg_send_message(chat_id, "Использование: <code>/unban AST-XXXX...</code>")
            return
        key_code = parts[1].strip()
        with get_db() as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
            if not row:
                tg_send_message(chat_id, "❌ Ключ не найден!")
                return
            conn.execute("UPDATE keys SET is_banned = 0, ban_reason = NULL WHERE id = ?", (row["id"],))
            conn.commit()
        tg_send_message(chat_id, f"✅ <b>Ключ <code>{key_code}</code> разблокирован!</b>")

    elif text.startswith("/info"):
        parts = text.split()
        if len(parts) < 2:
            tg_send_message(chat_id, "Использование: <code>/info AST-XXXX...</code>")
            return
        key_code = parts[1].strip()
        with get_db() as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
            if not row:
                tg_send_message(chat_id, "❌ Ключ не найден!")
                return
            status = "🔴 ЗАБАНЕН" if row["is_banned"] else ("🟢 АКТИВЕН" if row["hwid"] else "🟡 НЕ АКТИВИРОВАН")
            exp_str = "Навсегда" if row["is_lifetime"] else (row["expires_at"] or f"{row['duration_days']} дн. с момента активации")
            info_text = (
                f"ℹ️ <b>Информация о лицензии:</b>\n\n"
                f"🔑 Ключ: <code>{row['key_code']}</code>\n"
                f"Статус: <b>{status}</b>\n"
                f"⏳ Срок: {exp_str}\n"
                f"🖥️ HWID: <code>{row['hwid'] or 'Не привязан'}</code>\n"
                f"👤 Заметка: {row['user_note'] or 'Нет'}\n"
                f"🌐 Последний IP: <code>{row['last_ip'] or 'Нет'}</code>\n"
                f"🕒 Последний вход: <code>{row['last_login'] or 'Нет'}</code>"
            )
            tg_send_message(chat_id, info_text)

    elif text == "/backup" or text == "/db":
        if os.path.exists(DB_FILE):
            tg_send_document(chat_id, DB_FILE, caption="💾 <b>Резервная копия базы данных Astarius Client</b>")
        else:
            tg_send_message(chat_id, "❌ Файл базы данных еще не создан.")

    elif text == "/stats":
        with get_db() as conn:
            total = conn.execute("SELECT COUNT(*) as c FROM keys").fetchone()["c"]
            activated = conn.execute("SELECT COUNT(*) as c FROM keys WHERE hwid IS NOT NULL AND is_banned = 0").fetchone()["c"]
            banned = conn.execute("SELECT COUNT(*) as c FROM keys WHERE is_banned = 1").fetchone()["c"]
            unactivated = conn.execute("SELECT COUNT(*) as c FROM keys WHERE hwid IS NULL AND is_banned = 0").fetchone()["c"]

        stats_text = (
            "📊 <b>Статистика Astarius Client:</b>\n\n"
            f"• Всего создано ключей: <b>{total}</b>\n"
            f"• 🟢 Активных пользователей: <b>{activated}</b>\n"
            f"• 🟡 Неактивированных ключей: <b>{unactivated}</b>\n"
            f"• 🔴 Заблокированных: <b>{banned}</b>\n"
            f"• 📁 Хранилище: <code>{DB_FILE}</code>"
        )
        tg_send_message(chat_id, stats_text, reply_markup=build_main_keyboard())

def handle_tg_callback(cb: dict):
    cb_id = cb.get("id")
    from_user = cb.get("from", {})
    user_id = from_user.get("id")
    chat_id = cb.get("message", {}).get("chat", {}).get("id")
    data = cb.get("data", "")

    if user_id not in ADMIN_IDS:
        tg_api_call("answerCallbackQuery", {"callback_query_id": cb_id, "text": "Доступ запрещен", "show_alert": True})
        return

    tg_api_call("answerCallbackQuery", {"callback_query_id": cb_id})

    if data == "gen_30":
        k = create_license_key(30, "TG Button")
        tg_send_message(chat_id, f"✅ <b>Ключ на 30 дней:</b>\n<code>{k}</code>")
    elif data == "gen_90":
        k = create_license_key(90, "TG Button")
        tg_send_message(chat_id, f"✅ <b>Ключ на 90 дней:</b>\n<code>{k}</code>")
    elif data == "gen_life":
        k = create_license_key(-1, "TG Button Lifetime")
        tg_send_message(chat_id, f"👑 <b>Вечный ключ (Lifetime):</b>\n<code>{k}</code>")
    elif data == "stats":
        with get_db() as conn:
            total = conn.execute("SELECT COUNT(*) as c FROM keys").fetchone()["c"]
            activated = conn.execute("SELECT COUNT(*) as c FROM keys WHERE hwid IS NOT NULL AND is_banned = 0").fetchone()["c"]
        tg_send_message(chat_id, f"📊 <b>Всего ключей:</b> {total}\n🟢 <b>Активно:</b> {activated}")
    elif data == "backup_db":
        if os.path.exists(DB_FILE):
            tg_send_document(chat_id, DB_FILE, caption="💾 <b>Резервная копия базы данных Astarius Client</b>")
        else:
            tg_send_message(chat_id, "❌ Файл базы данных не найден.")
    elif data == "list_keys":
        with get_db() as conn:
            rows = conn.execute("SELECT * FROM keys ORDER BY id DESC LIMIT 10").fetchall()
            if not rows:
                tg_send_message(chat_id, "📋 Список пуст.")
                return
            lines = ["📋 <b>Последние 10 ключей:</b>\n"]
            for r in rows:
                st = "🔴" if r["is_banned"] else ("🟢" if r["hwid"] else "🟡")
                exp = "Lifetime" if r["is_lifetime"] else f"{r['duration_days']}d"
                lines.append(f"{st} <code>{r['key_code']}</code> ({exp}) — {r['user_note'] or 'No note'}")
            tg_send_message(chat_id, "\n".join(lines))

def telegram_polling_loop():
    print("[*] Starting Telegram Bot polling loop...")
    offset = 0
    while True:
        try:
            url = f"https://api.telegram.org/bot{BOT_TOKEN}/getUpdates?offset={offset}&timeout=20"
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("ok"):
                    for update in data.get("result", []):
                        offset = update["update_id"] + 1
                        if "message" in update:
                            handle_tg_message(update["message"])
                        elif "callback_query" in update:
                            handle_tg_callback(update["callback_query"])
        except Exception as e:
            time.sleep(3)

# =============================================================================
#                               MAIN RUNNER
# =============================================================================

def start_http_server():
    server = HTTPServer(("0.0.0.0", PORT), AuthHTTPHandler)
    print(f"[+] HTTP Auth Server running on port {PORT}")
    server.serve_forever()

if __name__ == "__main__":
    print("==================================================")
    print("      ASTARIUS LICENSING & AUTH SERVER v1.4       ")
    print("==================================================")
    print(f"[*] Admin IDs: {ADMIN_IDS}")
    print(f"[*] Database File: {DB_FILE}")

    # Start Telegram polling in background thread
    tg_thread = threading.Thread(target=telegram_polling_loop, daemon=True)
    tg_thread.start()

    # Notify admins on startup
    tg_notify_admins("🚀 <b>Сервер авторизации Astarius v1.4 запущен!</b>\nИспользуйте /start для вызова панели управления.")

    # Start HTTP REST server
    try:
        start_http_server()
    except KeyboardInterrupt:
        print("\n[!] Shutting down server...")
