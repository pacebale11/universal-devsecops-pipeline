"""DELIBERATELY VULNERABLE. Exists so the pipeline has something to catch. Never deploy it."""
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.get("/users")
def users():
    name = request.args.get("name", "")
    db = sqlite3.connect("app.db")
    rows = db.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()
    return {"users": rows}


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
