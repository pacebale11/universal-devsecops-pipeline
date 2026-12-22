// The same service as ../../vulnerable-app/node, with every finding fixed.
const { execFile } = require("node:child_process");
const { isIP } = require("node:net");
const express = require("express");
const db = require("./db");

const app = express();
app.disable("x-powered-by");

app.get("/users", async (req, res) => {
  const rows = await db.query("SELECT id, name FROM users WHERE name = ?", [String(req.query.name)]);
  res.json(rows.map((row) => row.name));
});

app.get("/ping", (req, res) => {
  const host = String(req.query.host);
  if (!isIP(host)) return res.status(400).json({ error: "host must be an IP address" });
  execFile("ping", ["-c", "1", "--", host], (error) => res.json({ reachable: !error }));
});

app.listen(8000);
