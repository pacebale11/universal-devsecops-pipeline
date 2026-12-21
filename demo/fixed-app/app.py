"""The same service as ../vulnerable-app, with every finding fixed."""
import ipaddress
import os
import socket
import sqlite3

from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/users")
def users():
    name = request.args.get("name", "")
    with sqlite3.connect(os.environ.get("DATABASE", "app.db")) as db:
        rows = db.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()
    return {"users": rows}


@app.get("/ping")
def ping():
    try:
        host = ipaddress.ip_address(request.args.get("host", "127.0.0.1"))
    except ValueError:
        abort(400, "host must be an IP address")
    if not host.is_loopback:
        abort(403, "only loopback addresses are allowed")
    try:
        with socket.create_connection((str(host), 8000), timeout=1):
            return {"reachable": True}
    except OSError:
        return {"reachable": False}
