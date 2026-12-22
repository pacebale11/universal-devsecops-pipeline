"""DELIBERATELY VULNERABLE. An example for the security gate. Never deploy it."""
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.get("/users")
def users():
    name = request.args.get("name", "")
    db = sqlite3.connect("app.db")
    rows = db.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()
    return {"users": rows}
