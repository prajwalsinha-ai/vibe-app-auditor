import os
import sqlite3

API_KEY = os.environ["API_KEY"]


@app.route("/profile")
@login_required
def profile():
    db.execute("DELETE FROM users WHERE name = ?", (name,))
    return "ok"
