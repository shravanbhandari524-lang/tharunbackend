import fs from "fs";
import path from "path";
import dotenv from "dotenv";

// index.js loads .env AFTER its imports run, so load it here too
dotenv.config({ quiet: true });

// Must be the SAME folder your server saves uploads into.
// Uses UPLOAD_DIR from .env (same variable index.js uses for BASE_DIR)
const ROOT = path.resolve(process.env.UPLOAD_DIR || "uploads");

// Always keep this much disk free so the server never fills up completely
const RESERVE = Number(process.env.RESERVE_MB || 500) * 1024 * 1024;

const fmt = (b) =>
  b >= 1073741824
    ? (b / 1073741824).toFixed(2) + " GB"
    : b > 1048576
      ? (b / 1048576).toFixed(2) + " MB"
      : (b / 1024).toFixed(1) + " KB";

// Reads the disk that holds the uploads folder (needs Node 18.15+)
export async function readSpace() {
  fs.mkdirSync(ROOT, { recursive: true });
  const s = await fs.promises.statfs(ROOT);
  const total = s.blocks * s.bsize;
  const free = s.bavail * s.bsize;
  const used = (s.blocks - s.bfree) * s.bsize;
  return {
    total,
    used,
    free,
    reserve: RESERVE,
    available: Math.max(0, free - RESERVE),
  };
}

// GET /space
export const spaceRoute = async (req, res) => {
  try {
    res.json(await readSpace());
  } catch (err) {
    console.error("space check failed:", err);
    res.status(500).json({ message: "could not read server storage" });
  }
};

// Runs BEFORE multer on POST /upload.
// Backstop only: the app checks exact numbers before it uploads.
// The zip is on disk while it is unpacked, so we need roughly 2x its size.
export const checkSpace = async (req, res, next) => {
  try {
    const zipSize = Number(req.headers["content-length"] || 0);
    const needed = zipSize * 2;
    const { available } = await readSpace();

    if (needed > available) {
      res.set("Connection", "close"); // stop the client from sending the rest
      return res.status(507).json({
        flag: "no_space",
        message: `Not enough space on the server: needs about ${fmt(needed)}, only ${fmt(available)} available`,
        needed,
        available,
      });
    }
    next();
  } catch (err) {
    console.error("space guard failed:", err);
    next(); // if the check itself breaks, don't block uploads
  }
};
