import re
import os
import sqlite3
import secrets
import json
from datetime import datetime, timezone
from functools import wraps
from io import BytesIO

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file, abort
from werkzeug.security import check_password_hash, generate_password_hash
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "exam_results.db")
GRADING_PATH = os.path.join(APP_DIR, "grading_data.json")
with open(GRADING_PATH, encoding="utf-8") as f:
    GRADING = json.load(f)

app = Flask(__name__)
app.secret_key = os.environ.get("smech@2026") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)

# Static administrator credentials (change before public deployment).
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "smech@2026"
ADMIN_PASSWORD_HASH = generate_password_hash(ADMIN_PASSWORD)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                username TEXT UNIQUE COLLATE NOCASE,
                email TEXT,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                submitted_at TEXT NOT NULL,
                student_name TEXT NOT NULL,
                student_id INTEGER,
                student_email TEXT,
                mcq_marks REAL NOT NULL,
                coding_marks REAL NOT NULL,
                total_marks REAL NOT NULL,
                max_marks REAL NOT NULL,
                answers_json TEXT NOT NULL
            )
        """)
        # Migrate databases created by the previous username-based version.
        student_columns = {row["name"] for row in conn.execute("PRAGMA table_info(students)")}
        if "email" not in student_columns:
            conn.execute("ALTER TABLE students ADD COLUMN email TEXT")
        submission_columns = {row["name"] for row in conn.execute("PRAGMA table_info(submissions)")}
        if "student_id" not in submission_columns:
            conn.execute("ALTER TABLE submissions ADD COLUMN student_id INTEGER")
        if "student_email" not in submission_columns:
            conn.execute("ALTER TABLE submissions ADD COLUMN student_email TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_students_email_unique ON students(email COLLATE NOCASE) WHERE email IS NOT NULL")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_one_submission_per_student ON submissions(student_id) WHERE student_id IS NOT NULL")


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


def student_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("student_id"):
            return redirect(url_for("student_login"))
        return fn(*args, **kwargs)
    return wrapper


@app.get("/")
def home():
    return redirect(url_for("exam" if session.get("student_id") else "student_login"))


@app.route("/register", methods=["GET", "POST"])
def student_register():
    error = None
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        # This checks the address format/domain only; it does not verify inbox ownership.
        email_pattern = r"^[A-Za-z0-9._%+-]+@gmail\.com$"
        if not full_name or len(full_name) > 120:
            error = "Enter a valid full name (maximum 120 characters)."
        elif not re.fullmatch(email_pattern, email, re.IGNORECASE):
            error = "Please use a valid Gmail address ending in @gmail.com."
        elif len(password) < 8:
            error = "Password must contain at least 8 characters."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            try:
                with get_db() as conn:
                    conn.execute(
                        "INSERT INTO students (full_name, username, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                        (full_name, email, email, generate_password_hash(password),
                         datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"))
                    )
                return redirect(url_for("student_login", registered="1"))
            except sqlite3.IntegrityError:
                error = "This Gmail address is already registered. Each Gmail account can register only once."
    return render_template("student_auth.html", mode="register", error=error, registered=False)


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as conn:
            student = conn.execute(
                "SELECT id, full_name, email, password_hash FROM students WHERE email = ? COLLATE NOCASE",
                (email,)
            ).fetchone()
            already_submitted = bool(student and conn.execute(
                "SELECT 1 FROM submissions WHERE student_id = ? LIMIT 1", (student["id"],)
            ).fetchone())
        if student and check_password_hash(student["password_hash"], password):
            if already_submitted:
                error = "This Gmail account has already submitted the exam. A second attempt is not allowed."
            else:
                session.clear()
                session["student_id"] = student["id"]
                session["student_name"] = student["full_name"]
                session["student_email"] = student["email"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("exam"))
        elif not error:
            error = "Invalid Gmail address or password."
    return render_template("student_auth.html", mode="login", error=error,
                           registered=request.args.get("registered") == "1")


@app.post("/student/logout")
@student_required
def student_logout():
    if request.form.get("csrf_token") != session.get("csrf_token"):
        abort(403)
    session.clear()
    return redirect(url_for("student_login"))


@app.get("/exam")
@student_required
def exam():
    with get_db() as conn:
        submitted = conn.execute(
            "SELECT 1 FROM submissions WHERE student_id = ? LIMIT 1",
            (session["student_id"],)
        ).fetchone()
    if submitted:
        return render_template("student_completed.html", student_name=session.get("student_name", ""),
                               student_email=session.get("student_email", ""))
    return render_template("exam.html", student_name=session.get("student_name", ""),
        student_email=session.get("student_email", ""), csrf=session.get("csrf_token"),
        mcqs=[{"type":"mcq","q":q["q"],"opts":q["opts"]} for q in GRADING["mcqs"]],
        coding=[{"q":q["q"]} for q in GRADING["coding"]])


@app.post("/submit")
@student_required
def submit():
    data = request.get_json(silent=True) or {}
    name = session.get("student_name", "")
    answers = data.get("answers")
    if not name or len(name) > 120:
        return jsonify(error="Please provide a valid student name."), 400
    if not isinstance(answers, list) or len(answers) != (len(GRADING["mcqs"]) + len(GRADING["coding"])):
        return jsonify(error="Invalid answer sheet."), 400

    # Recalculate all marks on the server. Never trust marks sent by a student's browser.
    mcq_marks = 0
    for i, q in enumerate(GRADING["mcqs"]):
        try:
            selected = int(answers[i]) if answers[i] is not None and str(answers[i]).strip() != "" else None
        except (TypeError, ValueError):
            selected = None
        if selected == q["a"]:
            mcq_marks += 1

    def normalize(value):
        return " ".join(str(value or "").lower().split())

    coding_marks = 0.0
    coding_question_marks = []
    offset = len(GRADING["mcqs"])
    for i, q in enumerate(GRADING["coding"]):
        answer = normalize(answers[offset + i])
        if not answer:
            mark = 0.0
        else:
            hits = sum(1 for key in q["keys"] if normalize(key) in answer)
            mark = round((hits / len(q["keys"])) * 2 * 2) / 2 if q["keys"] else 0.0
        coding_question_marks.append(mark)
        coding_marks += mark

    total_marks = mcq_marks + coding_marks
    submitted_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    with get_db() as conn:
        try:
            cur = conn.execute("""
                INSERT INTO submissions
                (submitted_at, student_name, student_id, student_email,
                 mcq_marks, coding_marks, total_marks, max_marks, answers_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (submitted_at, name, session["student_id"], session.get("student_email"),
                  mcq_marks, coding_marks, total_marks, 40,
                  json.dumps(answers, ensure_ascii=False)))
            submission_id = cur.lastrowid
        except sqlite3.IntegrityError:
            return jsonify(error="This Gmail account has already submitted the exam. Only one attempt is allowed."), 409

    return jsonify(ok=True, submission_id=submission_id, mcq_marks=mcq_marks,
                   coding_marks=coding_marks, total_marks=total_marks,
                   coding_question_marks=coding_question_marks)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session.clear()
            session["is_admin"] = True
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("admin_dashboard"))
        error = "Incorrect admin username or password."
    return render_template("admin_login.html", error=error)


@app.get("/admin")
@admin_required
def admin_dashboard():
    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
        latest = conn.execute("""
            SELECT id, submitted_at, student_name, mcq_marks, coding_marks, total_marks, max_marks
            FROM submissions ORDER BY id DESC LIMIT 15
        """).fetchall()
    return render_template("admin.html", count=count, latest=latest, csrf=session.get("csrf_token"))


@app.post("/admin/logout")
@admin_required
def admin_logout():
    if request.form.get("csrf_token") != session.get("csrf_token"):
        abort(403)
    session.clear()
    return redirect(url_for("admin_login"))


@app.get("/admin/export.xlsx")
@admin_required
def export_excel():
    import json
    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, submitted_at, student_name, student_email, mcq_marks, coding_marks,
                   total_marks, max_marks, answers_json
            FROM submissions ORDER BY id ASC
        """).fetchall()

    wb = Workbook()
    ws = wb.active
    ws.title = "Exam Marks"
    headers = ["Submission ID", "Submitted At", "Student Name", "Gmail ID", "MCQ Marks",
               "Coding Marks", "Total Marks", "Maximum Marks", "Percentage"]
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="243B70")
        cell.alignment = Alignment(horizontal="center")

    for row in rows:
        pct = (row["total_marks"] / row["max_marks"] * 100) if row["max_marks"] else 0
        ws.append([row["id"], row["submitted_at"], row["student_name"], row["student_email"],
                   row["mcq_marks"], row["coding_marks"], row["total_marks"],
                   row["max_marks"], round(pct, 2)])

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    widths = [15, 25, 28, 34, 14, 14, 14, 16, 14]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = width

    # A separate sheet preserves each submitted answer for admin review.
    detail = wb.create_sheet("Answer Details")
    detail.append(["Submission ID", "Student Name", "Gmail ID", "Submitted Answers (JSON)"])
    for cell in detail[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="243B70")
    for row in rows:
        detail.append([row["id"], row["student_name"], row["student_email"], row["answers_json"]])
    detail.column_dimensions["A"].width = 16
    detail.column_dimensions["B"].width = 28
    detail.column_dimensions["C"].width = 34
    detail.column_dimensions["D"].width = 110
    detail.freeze_panes = "A2"

    output = BytesIO()
    wb.save(output)
    output.seek(0)
    filename = "Pandas_EDA_Exam_Marks.xlsx"
    return send_file(output, as_attachment=True, download_name=filename,
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.get("/health")
def health():
    return jsonify(status="ok")


# Initialize database when the application starts
init_db()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=False
    )
