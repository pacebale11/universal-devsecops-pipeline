// DELIBERATELY VULNERABLE. Never deploy it.
const { exec } = require("node:child_process");
const express = require("express");
const _ = require("lodash");
const db = require("./db");

const app = express();

app.get("/users", async (req, res) => {
  const rows = await db.query(`SELECT id, name FROM users WHERE name = '${req.query.name}'`);
  res.json(_.map(rows, "name"));
});

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (error, stdout) => res.type("text/plain").send(stdout));
});

app.listen(8000);
