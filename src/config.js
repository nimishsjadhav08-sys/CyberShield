"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const dotenv = require("dotenv");

const BASE_DIR = path.resolve(__dirname, "..");
dotenv.config({ path: path.join(BASE_DIR, ".env") });

function resolveSecretKey() {
  const envSecret = (process.env.CYBERSHIELD_SECRET_KEY || "").trim();
  if (envSecret && envSecret !== "change-this-to-a-long-random-secret-in-production") {
    return envSecret;
  }
  const secretFile = path.join(BASE_DIR, "data", ".secret_key");
  fs.mkdirSync(path.dirname(secretFile), { recursive: true });
  if (fs.existsSync(secretFile)) {
    const stored = fs.readFileSync(secretFile, "utf8").trim();
    if (stored.length >= 32) return stored;
  }
  const generated = crypto.randomBytes(48).toString("base64url");
  fs.writeFileSync(secretFile, generated, "utf8");
  return generated;
}

const settings = {
  appName: "CyberShield",
  version: "1.0.0",
  env: process.env.NODE_ENV || "development",
  host: process.env.HOST || "127.0.0.1",
  port: Number.parseInt(process.env.PORT || "8000", 10),
  secretKey: resolveSecretKey(),
  dbPath: path.resolve(BASE_DIR, process.env.CYBERSHIELD_DB_PATH || "data/cybershield.db"),
  tokenTtlSeconds: 60 * 60 * 24 * 7,
  virustotalApiKey: (process.env.VIRUSTOTAL_API_KEY || "").trim(),
  urlscanApiKey: (process.env.URLSCAN_API_KEY || "").trim(),
  abuseipdbApiKey: (process.env.ABUSEIPDB_API_KEY || "").trim(),
  geminiApiKey: (process.env.GEMINI_API_KEY || "").trim(),
  openaiApiKey: (process.env.OPENAI_API_KEY || "").trim(),
  baseDir: BASE_DIR,
};

module.exports = { settings };

