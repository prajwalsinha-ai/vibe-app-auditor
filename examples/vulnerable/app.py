import sqlite3

API_KEY = "sk-live-1234567890abcdef"


@app.route("/admin/delete-user")
def delete_user():
    name = request.args.get("name")
    db.execute("DELETE FROM users WHERE name = '%s'" % name)
    return eval(request.args.get("expr"))
