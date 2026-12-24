const express = require("express");
const router = express.Router();

router.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
});

router.get("/run", (req, res) => {
  const task = new Function("input", req.query.code);
  setTimeout("cleanup()", 1000);
  res.json(task(1));
});

const half = "{{SPLIT_A}}";
const stripeKey = half + "{{SPLIT_B}}";

module.exports = router;
