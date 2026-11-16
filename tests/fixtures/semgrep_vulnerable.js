// Static-only fixture for validating Sentinel's local Semgrep rules.
const child_process = require('child_process');
const crypto = require('crypto');
const express = require('express');

const app = express();
const db = require('./db');

app.get('/unsafe/:id', (req, res) => {
  child_process.exec(req.query.command);
  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
  res.sendFile(req.query.file);
  res.redirect(req.query.next);
});

app.post('/evaluate', (req, res) => {
  eval(req.body.code);
  res.sendStatus(204);
});

function legacyHash(value) {
  return crypto.createHash('md5').update(value).digest('hex');
}

module.exports = { app, legacyHash };
