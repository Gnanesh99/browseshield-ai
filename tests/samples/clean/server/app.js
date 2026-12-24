const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const mysql = require("mysql2");
const { requireLogin, requireAdmin } = require("./auth");

const app = express();
app.use(helmet());
app.use(cors({ origin: "https://shop.example" }));
app.use(express.json());

const db = mysql.createConnection({ host: "localhost", password: process.env.DB_PASSWORD });
const labels = { password: "Password", passwordHint: "At-least-12-characters" };

app.get("/users", (req, res) => {
  // Never build this with "SELECT ..." + req.query.name
  db.query("SELECT * FROM users WHERE name = ?", [req.query.name], (err, rows) => res.json(rows));
});

app.get("/columns", (req, res) => {
  const sql = "SELECT id, name " + "FROM users";
  db.query(sql, (err, rows) => res.json(rows));
});

app.delete("/users/:id", requireLogin, requireAdmin, (req, res) => {
  db.query("DELETE FROM users WHERE id = ?", [req.params.id], () => res.sendStatus(204));
});

app.post("/profile", (req, res) => {
  if (!req.user) return res.sendStatus(401);
  return res.json({ updated: true, labels });
});

app.post("/login", (req, res) => res.sendStatus(204));

app.listen(3000);
