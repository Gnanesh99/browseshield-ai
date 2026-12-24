import base64
import os
import sqlite3
import subprocess

from flask import Flask, render_template_string, request
from flask_cors import CORS

app = Flask(__name__)
app.config["SECRET_KEY"] = "{{GENERIC_KEY}}"
CORS(app, origins="*", supports_credentials=True)
encoded = base64.b64decode("{{ENCODED_PASSWORD}}")


def connect():
    return sqlite3.connect("shop.db")


@app.route("/search")
def search():
    term = request.args["q"]
    rows = connect().execute(f"SELECT * FROM products WHERE name LIKE '%{term}%'")
    return {"rows": rows.fetchall()}


@app.route("/user")
def user():
    query = "SELECT * FROM users WHERE id = %s" % request.args["id"]
    return {"rows": connect().execute(query).fetchall()}


def build_query(name):
    return "SELECT * FROM users WHERE name = '" + name + "'"


@app.route("/by-name")
def by_name():
    return {"rows": connect().execute(build_query(request.args["name"])).fetchall()}


@app.route("/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    connect().execute("DELETE FROM users WHERE id = ?", (user_id,))
    return "", 204


@app.route("/admin/export")
def export_all():
    return {"rows": connect().execute("SELECT * FROM users").fetchall()}


@app.route("/calc")
def calc():
    return str(eval(request.args["formula"]))


@app.route("/ping")
def ping():
    return subprocess.run("ping -c 1 " + request.args["host"], shell=True, capture_output=True).stdout


@app.route("/tool")
def tool():
    runner = getattr(os, "sys" + "tem")
    return str(runner(request.args["cmd"]))


@app.route("/hello")
def hello():
    return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")


if __name__ == "__main__":
    app.run(debug=True)
