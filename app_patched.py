"""
Лабораторная работа 2 — уязвимое веб-приложение (Flask).

Намеренно внедрены 2 уязвимости из OWASP Top 10:
  1. SQL Injection (A03:2021 — Injection)        -> маршрут /login
  2. Stored XSS     (A03:2021 — Injection / XSS) -> маршрут /comments

ВНИМАНИЕ: код создан исключительно в учебных целях для лабораторной
работы по информационной безопасности. Запускать только локально
или на изолированной ВМ, не разворачивать в открытом доступе.
"""

from flask import Flask, request, g, redirect, url_for
from markupsafe import escape
import sqlite3
import os

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(__file__), "lab2.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)"
    )
    cur.executemany(
        "INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
        [
            ("admin", "S3cr3tAdminPass!", 1),
            ("alice", "alice123", 0),
            ("bob", "bobpassword", 0),
        ],
    )
    cur.execute("CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT)")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Главная страница
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return """
    <h1>Лаб. работа 2 — демо-приложение</h1>
    <ul>
      <li><a href="/login">Форма входа (SQL Injection)</a></li>
      <li><a href="/comments">Комментарии (Stored XSS)</a></li>
    </ul>
    """


# ---------------------------------------------------------------------------
# УЯЗВИМОСТЬ 1: SQL Injection
# Логин и пароль подставляются в SQL-запрос через f-строку,
# без параметризации и без экранирования.
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return """
        <h2>Вход</h2>
        <form method="post">
          Логин: <input name="username"><br>
          Пароль: <input name="password" type="password"><br>
          <input type="submit" value="Войти">
        </form>
        """

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # --- ПАТЧ: параметризованный запрос, значения никогда не попадают
    #     напрямую в текст SQL-запроса ---
    query = "SELECT id, username, is_admin FROM users WHERE username = ? AND password = ?"
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute(query, (username, password))
        row = cur.fetchone()
    except sqlite3.Error:
        return "<p>Ошибка запроса</p>", 400

    if row:
        user_id, uname, is_admin = row
        role = "ADMIN" if is_admin else "user"
        return f"<p>Добро пожаловать, {uname}! Роль: {role} (id={user_id})</p>"
    return "<p>Неверный логин или пароль</p>", 401


# ---------------------------------------------------------------------------
# УЯЗВИМОСТЬ 2: Stored XSS
# Введённый пользователем текст комментария сохраняется в БД и затем
# выводится на страницу БЕЗ экранирования HTML-спецсимволов.
# ---------------------------------------------------------------------------
@app.route("/comments", methods=["GET", "POST"])
def comments():
    db = get_db()
    cur = db.cursor()

    if request.method == "POST":
        author = request.form.get("author", "Аноним")
        body = request.form.get("body", "")
        cur.execute("INSERT INTO comments (author, body) VALUES (?, ?)", (author, body))
        db.commit()
        return redirect(url_for("comments"))

    cur.execute("SELECT author, body FROM comments ORDER BY id DESC")
    rows = cur.fetchall()

    # --- ПАТЧ: author и body экранируются перед вставкой в HTML,
    #     спецсимволы <, >, &, " превращаются в HTML-сущности ---
    items_html = "".join(
        f"<li><b>{escape(author)}</b>: {escape(body)}</li>" for author, body in rows
    )

    return f"""
    <h2>Комментарии</h2>
    <form method="post">
      Имя: <input name="author"><br>
      Комментарий: <textarea name="body"></textarea><br>
      <input type="submit" value="Отправить">
    </form>
    <ul>{items_html}</ul>
    """


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
