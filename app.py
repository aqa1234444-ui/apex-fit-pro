import os
import json
import time
import secrets
import sqlite3
import threading
import urllib.parse
from collections import defaultdict
from datetime import datetime, timedelta
from functools import wraps

import requests
from dotenv import load_dotenv
from flask import Flask, render_template, request, jsonify, session, send_from_directory, Response
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

app = Flask(__name__)

# --- Security Configuration ---
IS_PRODUCTION = os.getenv("IS_PRODUCTION", "false").lower() == "true"
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"
ALLOW_DEMO_PAYMENTS = os.getenv("ALLOW_DEMO_PAYMENTS", "true").lower() == "true"

env_secret = os.getenv("SECRET_KEY", "").strip()
if not env_secret or env_secret == "apex_fit_super_secret_key_2026":
    env_secret = secrets.token_hex(32)
app.secret_key = env_secret

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1MB max payload size
)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "apex_fit.db")
POLLINATIONS_KEY = os.getenv("POLLINATIONS_API_KEY", "").strip()


# --- Thread-Safe Sliding-Window Rate Limiter (Zero external dependencies) ---
_rate_lock = threading.Lock()
_rate_buckets = defaultdict(list)


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def rate_limit(max_calls: int, window_seconds: int):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            now = time.time()
            key = f"{fn.__name__}:{get_client_ip()}"
            with _rate_lock:
                timestamps = [t for t in _rate_buckets[key] if now - t < window_seconds]
                if len(timestamps) >= max_calls:
                    return jsonify({"error": "طلبات كثيرة جداً! يرجى الانتظار دقيقة واحدة قبل المحاولة مجدداً."}), 429
                timestamps.append(now)
                _rate_buckets[key] = timestamps
            return fn(*args, **kwargs)
        return wrapper
    return decorator


# --- Security Headers & CSRF Origin Validation ---
@app.before_request
def csrf_origin_check():
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        origin = request.headers.get("Origin")
        referer = request.headers.get("Referer")
        check_url = origin or referer
        if check_url:
            parsed = urllib.parse.urlparse(check_url)
            if parsed.netloc and parsed.netloc != request.host:
                return jsonify({"error": "تم رفض الطلب لأسباب أمنية (CSRF Protection)."}), 403


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "frame-ancestors 'none'; "
        "base-uri 'self';"
    )
    if IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# --- Database Helpers ---
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            contact TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            category TEXT DEFAULT 'youth',
            age INTEGER DEFAULT 26,
            weight REAL DEFAULT 78,
            height REAL DEFAULT 176,
            discipline TEXT DEFAULT 'bodybuilding',
            equipment TEXT DEFAULT 'gym',
            goal TEXT DEFAULT 'bulk',
            injuries_json TEXT DEFAULT '[]',
            course_level INTEGER DEFAULT 1,
            sessions_count INTEGER DEFAULT 0,
            streak INTEGER DEFAULT 1,
            frozen INTEGER DEFAULT 0,
            overload_unlocked INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS measurements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            date_str TEXT NOT NULL,
            weight REAL NOT NULL,
            waist REAL NOT NULL,
            chest REAL NOT NULL,
            arm REAL NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            course_level INTEGER NOT NULL,
            amount REAL NOT NULL,
            method TEXT NOT NULL,
            status TEXT DEFAULT 'verified',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)
    conn.commit()
    conn.close()


init_db()


def clamp_float(val, low, high, default):
    try:
        num = float(val)
        return max(low, min(high, num))
    except (TypeError, ValueError):
        return default


def clamp_int(val, low, high, default):
    try:
        num = int(val)
        return max(low, min(high, num))
    except (TypeError, ValueError):
        return default


def serialize_user(row):
    if not row:
        return None
    return {
        "id": row["id"],
        "name": row["name"],
        "contact": row["contact"],
        "category": row["category"],
        "age": row["age"],
        "weight": row["weight"],
        "height": row["height"],
        "discipline": row["discipline"],
        "equipment": row["equipment"],
        "goal": row["goal"],
        "injuries": json.loads(row["injuries_json"] or "[]"),
        "course_level": row["course_level"],
        "sessions_count": row["sessions_count"],
        "streak": row["streak"],
        "frozen": bool(row["frozen"]),
        "overload_unlocked": bool(row["overload_unlocked"]),
    }


# --- Core & PWA Routes ---
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/manifest.json")
def manifest():
    return send_from_directory("static", "manifest.json", mimetype="application/manifest+json")


@app.route("/sw.js")
def service_worker():
    return send_from_directory("static", "sw.js", mimetype="application/javascript")


# --- Auth APIs (Rate-Limited & Validated) ---
@app.route("/api/register", methods=["POST"])
@rate_limit(max_calls=5, window_seconds=60)
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()[:60]
    contact = (data.get("contact") or "").strip().lower()[:80]
    password = data.get("password") or ""

    if len(name) < 2 or len(contact) < 5:
        return jsonify({"error": "يرجى إدخال اسم صحيح ورقم هاتف أو بريد إلكتروني صالح."}), 400
    if len(password) < 6 or len(password) > 128:
        return jsonify({"error": "يجب أن تتكون كلمة المرور من 6 أحرف على الأقل."}), 400

    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (name, contact, password_hash) VALUES (?, ?, ?)",
            (name, contact, generate_password_hash(password)),
        )
        user_id = cur.lastrowid
        cur.execute(
            "INSERT INTO measurements (user_id, date_str, weight, waist, chest, arm) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, datetime.now().strftime("%m/%d"), 78, 88, 100, 35),
        )
        conn.commit()
        session.clear()
        session.permanent = True
        session["user_id"] = user_id
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return jsonify({"message": "تم إنشاء الحساب وتفعيل الكورس الأول المجاني بأمان!", "user": serialize_user(user)})
    except sqlite3.IntegrityError:
        return jsonify({"error": "هذا الرقم أو البريد مسجل مسبقاً. يرجى تسجيل الدخول."}), 409
    finally:
        conn.close()


@app.route("/api/login", methods=["POST"])
@rate_limit(max_calls=6, window_seconds=60)
def login():
    data = request.get_json(silent=True) or {}
    contact = (data.get("contact") or "").strip().lower()[:80]
    password = data.get("password") or ""

    if not contact or not password:
        return jsonify({"error": "يرجى إدخال بيانات الدخول."}), 400

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE contact = ?", (contact,)).fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "بيانات الدخول غير صحيحة."}), 401

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    return jsonify({"message": "تم تسجيل الدخول بنجاح!", "user": serialize_user(user)})


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "تم تسجيل الخروج بأمان."})


@app.route("/api/me", methods=["GET"])
def me():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"logged_in": False})

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not user:
        conn.close()
        session.clear()
        return jsonify({"logged_in": False})

    measures = conn.execute(
        "SELECT date_str as date, weight as w, waist, chest, arm FROM measurements WHERE user_id = ? ORDER BY id ASC",
        (uid,),
    ).fetchall()
    conn.close()

    return jsonify({
        "logged_in": True,
        "user": serialize_user(user),
        "measurements": [dict(m) for m in measures],
    })


# --- Profile, Measurements & Progress ---
@app.route("/api/profile", methods=["POST"])
@rate_limit(max_calls=20, window_seconds=60)
def update_profile():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"saved": False, "guest": True})

    data = request.get_json(silent=True) or {}
    allowed_cats = {"youth", "women", "teens", "seniors"}
    allowed_disc = {"bodybuilding", "fitness", "crossfit", "physical", "strength", "endurance"}
    allowed_equip = {"gym", "home", "machines", "barbell", "dumbbells", "bodyweight"}
    allowed_goals = {"bulk", "cut", "maintain"}
    allowed_injuries = {"knee", "back", "shoulder", "bp"}

    name = (data.get("name") or "بطل").strip()[:60]
    category = data.get("category") if data.get("category") in allowed_cats else "youth"
    age = clamp_int(data.get("age"), 12, 95, 26)
    weight = clamp_float(data.get("weight"), 30, 250, 78)
    height = clamp_float(data.get("height"), 110, 230, 176)
    discipline = data.get("discipline") if data.get("discipline") in allowed_disc else "bodybuilding"
    equipment = data.get("equipment") if data.get("equipment") in allowed_equip else "gym"
    goal = data.get("goal") if data.get("goal") in allowed_goals else "bulk"
    raw_inj = data.get("injuries") if isinstance(data.get("injuries"), list) else []
    injuries = [i for i in raw_inj if i in allowed_injuries]

    conn = get_db()
    conn.execute("""
        UPDATE users SET name=?, category=?, age=?, weight=?, height=?, discipline=?, equipment=?, goal=?, injuries_json=?
        WHERE id=?
    """, (name, category, age, weight, height, discipline, equipment, goal, json.dumps(injuries), uid))
    conn.commit()
    conn.close()
    return jsonify({"saved": True})


@app.route("/api/measurements", methods=["POST"])
@rate_limit(max_calls=15, window_seconds=60)
def add_measurement():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "يرجى تسجيل الدخول لحفظ القياسات."}), 401

    data = request.get_json(silent=True) or {}
    w = clamp_float(data.get("w"), 30, 250, 78)
    waist = clamp_float(data.get("waist"), 40, 200, 88)
    chest = clamp_float(data.get("chest"), 50, 200, 100)
    arm = clamp_float(data.get("arm"), 15, 80, 35)

    date_str = datetime.now().strftime("%m/%d")
    conn = get_db()
    conn.execute(
        "INSERT INTO measurements (user_id, date_str, weight, waist, chest, arm) VALUES (?, ?, ?, ?, ?, ?)",
        (uid, date_str, w, waist, chest, arm),
    )
    conn.commit()
    measures = conn.execute(
        "SELECT date_str as date, weight as w, waist, chest, arm FROM measurements WHERE user_id = ? ORDER BY id ASC",
        (uid,),
    ).fetchall()
    conn.close()
    return jsonify({"measurements": [dict(m) for m in measures]})


@app.route("/api/progress", methods=["POST"])
@rate_limit(max_calls=30, window_seconds=60)
def update_progress():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"saved": False})

    data = request.get_json(silent=True) or {}
    sessions_val = clamp_int(data.get("sessions"), 0, 12, 0)
    streak_val = clamp_int(data.get("streak"), 1, 3650, 1)

    conn = get_db()
    conn.execute(
        "UPDATE users SET sessions_count=?, streak=?, frozen=?, overload_unlocked=? WHERE id=?",
        (sessions_val, streak_val, 1 if data.get("frozen") else 0, 1 if data.get("overload_unlocked") else 0, uid),
    )
    conn.commit()
    conn.close()
    return jsonify({"saved": True})


# --- Protected Course Upgrade Endpoint ---
@app.route("/api/upgrade", methods=["POST"])
@rate_limit(max_calls=5, window_seconds=60)
def upgrade_course():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "سجّل دخولك أولاً لتوثيق ترقية الكورس في حسابك."}), 401

    if not ALLOW_DEMO_PAYMENTS:
        return jsonify({
            "error": "الدفع المباشر معطل حالياً؛ يجب إتمام الدفع عبر بوابة الدفع الرسمية (ZainCash / QiCard / Stripe Webhook) للتحقق الفعلي من الرصيد."
        }), 402

    data = request.get_json(silent=True) or {}
    course_prices = {2: 2.99, 3: 4.99, 4: 7.99}
    course_level = clamp_int(data.get("course_level"), 2, 4, 2)
    verified_amount = course_prices[course_level]
    method = (data.get("method") or "ZainCash")[:40]

    conn = get_db()
    conn.execute("UPDATE users SET course_level=?, sessions_count=0, frozen=0 WHERE id=?", (course_level, uid))
    conn.execute(
        "INSERT INTO payments (user_id, course_level, amount, method, status) VALUES (?, ?, ?, ?, ?)",
        (uid, course_level, verified_amount, method, "demo_verified"),
    )
    conn.commit()
    conn.close()
    return jsonify({"message": f"تم فتح الكورس {course_level} وتوثيق الرسوم (${verified_amount}) عبر {method}!"})


# --- AI Coach Endpoint (Rate-Limited) ---
@app.route("/api/ai-coach", methods=["POST"])
@rate_limit(max_calls=12, window_seconds=60)
def ai_coach():
    data = request.get_json(silent=True) or {}
    question = (data.get("question") or "").strip()[:500]
    ramadan_mode = bool(data.get("ramadanMode", False))
    if not question:
        return jsonify({"answer": "اكتب سؤالك التدريبي أو الغذائي وسأجيبك فوراً."})

    profile = data.get("profile") or {}
    uid = session.get("user_id")
    if uid:
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        conn.close()
        if row:
            profile = serialize_user(row)

    name = str(profile.get("name", "بطل"))[:50]
    age = clamp_int(profile.get("age"), 12, 95, 26)
    weight = clamp_float(profile.get("weight"), 30, 250, 78)
    height = clamp_float(profile.get("height"), 110, 230, 176)
    category = str(profile.get("category", "youth"))[:20]
    goal = str(profile.get("goal", "bulk"))[:20]
    injuries = profile.get("injuries", []) if isinstance(profile.get("injuries"), list) else []

    system_prompt = (
        f"أنت مدرب كمال أجسام وخبير تغذية رياضية محترف في منصة APEX FIT PRO. "
        f"أجب باللغة العربية بأسلوب عملي ومباشر ومختصر (4-6 أسطر). "
        f"بيانات المتدرب: الاسم {name}، العمر {age}، الوزن {weight} كغم، الطول {height} سم، "
        f"الفئة {category}، الهدف {goal}، الإصابات: {injuries or 'لا توجد'}، "
        f"وضع رمضان: {'مفعّل' if ramadan_mode else 'غير مفعّل'}. "
        f"راعِ إصاباته وعمره بدقة في كل نصيحة ولا تخرج عن مجال الرياضة والتغذية."
    )

    if POLLINATIONS_KEY and "ضع_" not in POLLINATIONS_KEY:
        try:
            resp = requests.post(
                "https://gen.pollinations.ai/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {POLLINATIONS_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": "openai",
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": question},
                    ],
                },
                timeout=20,
            )
            if resp.status_code == 200:
                ai_text = resp.json()["choices"][0]["message"]["content"]
                return jsonify({"answer": ai_text, "source": "AI Cloud"})
        except Exception:
            pass

    q_lower = question.lower()
    injury_note = f" (مع مراعاة حماية {', '.join(injuries)})" if injuries else ""
    protein_need = round(float(weight) * 2.0)

    if any(w in q_lower for w in ["بروتين", "أكل", "وجبة", "تغذية", "دسمة", "عوض"]):
        ans = (
            f"مرحباً {name}، لوزنك ({weight} كغم) تحتاج تقريباً {protein_need} جم بروتين يومياً. "
            f"إذا أكلت وجبة دسمة اليوم، قلل النشويات في الوجبتين التاليتين وأضف 25 دقيقة مشي سريع. "
            f"{'وفي رمضان وزع البروتين بين الإفطار والسحور.' if ramadan_mode else ''}"
        )
    elif any(w in q_lower for w in ["بديل", "سكوات", "ركبة", "ظهر", "كتف", "ألم", "إصابة"]):
        ans = (
            f"بناءً على عمرك ({age} سنة){injury_note}: "
            f"تجنب الحركات التي تسبب ألماً بالمفصل. للركبة استبدل السكوات بجسر الأرداف، "
            f"وللظهر استبدل الديدليفت بالسحب الأرضي جالساً."
        )
    elif any(w in q_lower for w in ["مكمل", "كرياتين", "واي", "بروتين باودر"]):
        if age < 18:
            ans = f"لعمرك ({age} سنة)، نعتمد على الغذاء الطبيعي فقط ونمنع المنبهات وحوارق الدهون."
        else:
            ans = f"المكملات الآمنة لهدفك: الكرياتين (5 جم يومياً) مع شرب {round(weight*0.035, 1)} لتر ماء، والواي بروتين عند الحاجة."
    else:
        ans = (
            f"نصيحة مدربك لـ {name} (العمر {age}، الوزن {weight} كغم){injury_note}: "
            f"التزم بـ 3-4 حصص أسبوعياً وسجّل أوزانك في مرافق الجيم الحي لتفعيل الزيادة التدريجية."
        )
    return jsonify({"answer": ans, "source": "Smart Engine"})


# --- Exercise Illustration Image Proxy (Rate-Limited) ---
@app.route("/api/exercise-image")
@rate_limit(max_calls=15, window_seconds=60)
def exercise_image():
    ex_name = (request.args.get("name") or "fitness exercise").strip()[:80]
    safe_svg_name = (
        ex_name.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )

    if POLLINATIONS_KEY and "ضع_" not in POLLINATIONS_KEY:
        prompt = urllib.parse.quote(f"clean anatomical fitness illustration showing proper gym form for {ex_name}, dark background, vector style")
        url = f"https://gen.pollinations.ai/image/{prompt}?width=600&height=400&nologo=true"
        try:
            r = requests.get(url, headers={"Authorization": f"Bearer {POLLINATIONS_KEY}"}, timeout=20)
            if r.status_code == 200:
                return Response(r.content, mimetype=r.headers.get("Content-Type", "image/jpeg"))
        except Exception:
            pass

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="600" height="320" viewBox="0 0 600 320">
      <rect width="600" height="320" rx="16" fill="#0d121c"/>
      <rect x="20" y="20" width="560" height="280" rx="12" fill="none" stroke="#e63946" stroke-width="2" stroke-dasharray="8 6"/>
      <text x="300" y="130" fill="#f59e0b" font-size="42" text-anchor="middle">🏋️‍♂️</text>
      <text x="300" y="185" fill="#f1f5f9" font-family="Tahoma, sans-serif" font-size="22" font-weight="bold" text-anchor="middle">{safe_svg_name}</text>
      <text x="300" y="225" fill="#94a3b8" font-family="Tahoma, sans-serif" font-size="14" text-anchor="middle">APEX FIT PRO — توضيح التمرين</text>
    </svg>"""
    return Response(svg, mimetype="image/svg+xml")


if __name__ == "__main__":
    app.run(debug=FLASK_DEBUG, host="0.0.0.0", port=int(os.getenv("PORT", 5000)))