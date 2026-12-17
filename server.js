"use strict";

const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const { settings } = require("./src/config");
const { initDb } = require("./src/database");
const authRoutes = require("./src/routes/authRoutes");
const scanRoutes = require("./src/routes/scanRoutes");
const intelRoutes = require("./src/routes/intelRoutes");
const reportRoutes = require("./src/routes/reportRoutes");
const systemRoutes = require("./src/routes/systemRoutes");

function copyGeneratedVisualsIfPresent() {
  const artifactDir = "C:\\Users\\Prachita Jadhav\\.gemini\\antigravity\\brain\\a45a9aaf-41e9-4d20-89dc-2ff060b1c5d9";
  const destDir = path.join(settings.baseDir, "static", "assets");
  const mapping = [
    ["hero_hacker_1797343205453.jpg", "hero-hacker.jpg"],
    ["digital_skull_1797343208787.jpg", "digital-skull.jpg"],
    ["surveillance_screens_1797343211049.jpg", "surveillance-screens.jpg"],
  ];
  try {
    for (const [srcName, dstName] of mapping) {
      const srcPath = path.join(artifactDir, srcName);
      const dstPath = path.join(destDir, dstName);
      if (fs.existsSync(srcPath) && !fs.existsSync(dstPath)) {
        fs.copyFileSync(srcPath, dstPath);
      }
    }
  } catch {
    // SVG fallbacks in static/assets/ handle missing JPGs gracefully
  }
}

function createApp() {
  const app = express();

  app.use(express.json({ limit: "1mb" }));
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
  });

  app.use("/api/auth", authRoutes);
  app.use("/api", scanRoutes);
  app.use("/api/intel", intelRoutes);
  app.use("/api", reportRoutes);
  app.use("/api", systemRoutes);

  const staticDir = path.join(settings.baseDir, "static");
  if (fs.existsSync(staticDir)) {
    app.use("/static", express.static(staticDir));
  }

  app.get("/", (_req, res) => {
    res.sendFile(path.join(staticDir, "index.html"));
  });

  return app;
}

async function startServer() {
  copyGeneratedVisualsIfPresent();
  await initDb();
  const app = createApp();
  return new Promise((resolve) => {
    const server = app.listen(settings.port, settings.host, () => {
      console.log(`[CyberShield] Command Center running at http://${settings.host}:${settings.port}`);
      resolve({ app, server });
    });
  });
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error("[CyberShield] Fatal startup error:", err);
    process.exit(1);
  });
}

module.exports = { createApp, startServer };

