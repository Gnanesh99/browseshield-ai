import ast
import os
import sqlite3
import subprocess

from flask import Flask, request
from flask_cors import CORS
from flask_login import current_user, login_required

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
CORS(app, origins=["https://shop.example"])


@app.route("/search")
def search():
    rows = sqlite3.connect("shop.db").execute("SELECT * FROM products WHERE name = ?", (request.args["q"],))
    return {"rows": rows.fetchall()}


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
def delete_user(user_id):
    return "", 204


@app.route("/admin/export")
def export_all():
    if not current_user.is_admin:
        return "", 403
    return {"rows": []}


@app.route("/version")
def version():
    subprocess.run(["git", "--version"], check=True)
    return {"value": ast.literal_eval("[1, 2]")}


if __name__ == "__main__":
    app.run(debug=False)
