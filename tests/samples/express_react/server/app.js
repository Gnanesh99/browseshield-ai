const express = require("express");
const cors = require("cors");
const mysql = require("mysql2");
const { exec } = require("child_process");

const app = express();
const db = mysql.createConnection({ host: "localhost", user: "root", password: "{{PASSWORD}}" });
const awsAccessKey = "{{AWS_KEY}}";

app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

app.get("/users", (req, res) => {
  db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'", (err, rows) => res.json(rows));
});

app.get("/orders", (req, res) => {
  const sql = `SELECT * FROM orders WHERE id = ${req.query.id}`;
  db.query(sql, (err, rows) => res.json(rows));
});

app.get("/items", (req, res) => {
  const table = req.query.table;
  const parts = ["SELECT * FROM", table];
  db.query(parts.join(" "), (err, rows) => res.json(rows));
});

app.post("/calc", (req, res) => {
  res.json({ value: eval(req.body.formula) });
});

app.delete("/users/:id", (req, res) => {
  db.query("DELETE FROM users WHERE id = ?", [req.params.id], () => res.sendStatus(204));
});

app.get("/admin/stats", (req, res) => {
  res.json({ users: 10 });
});

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

// Any logged-in user can read any invoice: the owner is not checked.
app.get("/invoices/:id", requireLogin, (req, res) => {
  db.query("SELECT * FROM invoices WHERE id = ?", [req.params.id], (err, rows) => res.json(rows));
});

function requireLogin(req, res, next) {
  return req.headers.authorization ? next() : res.sendStatus(401);
}

app.listen(3000);
