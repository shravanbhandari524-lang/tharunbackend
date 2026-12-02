import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import multer from "multer";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import yauzl from "yauzl";
import fs from "fs";
import fsp from "fs/promises";
import path from "path";
import { pipeline } from "stream/promises";
import { fileURLToPath } from "url";
import archiver from "archiver";
import { spaceRoute, checkSpace } from "./space.js";
import { cleanPath, safeJoin } from "./folderPath.js";
import crypto from "crypto";
dotenv.config({ quiet: true });

// ---------- config ----------
if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is missing in .env");
  process.exit(1);
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8080;
const BASE_DIR = path.resolve(
  process.env.UPLOAD_DIR || path.join(__dirname, "uploads"),
);
const SECURE = process.env.COOKIE_SECURE === "true";
const ONE_DAY = 24 * 60 * 60 * 1000;

const MAX_ENTRIES = 5000; // max files inside one zip
const MAX_UNZIPPED = 1024 * 1024 * 1024; // 1 GB total after unpacking

const COOKIE = {
  httpOnly: true,
  secure: SECURE,
  sameSite: SECURE ? "none" : "lax",
  path: "/",
};

// ---------- progress helpers ----------
const IS_TTY = process.stdout.isTTY;
const mb = (b) => (b / 1048576).toFixed(1);

const bar = (pct, width = 20) => {
  const filled = Math.round((pct / 100) * width);
  return "█".repeat(filled) + "░".repeat(width - filled);
};

// In a terminal: redraw one line. Otherwise (logs/pipes): print every 10%.
const makeReporter = (label) => {
  let lastBucket = -1;
  let lastDraw = 0;
  return {
    update(pct, text, force = false) {
      const now = Date.now();
      if (IS_TTY) {
        if (!force && now - lastDraw < 150) return;
        lastDraw = now;
        process.stdout.write(
          `\r[${label}] ${bar(pct)} ${String(Math.round(pct)).padStart(3)}%  ${text}   `,
        );
      } else {
        const bucket = Math.floor(pct / 10);
        if (bucket === lastBucket) return;
        lastBucket = bucket;
        console.log(`[${label}] ${Math.round(pct)}%  ${text}`);
      }
    },
    finish(text) {
      if (IS_TTY) process.stdout.write("\r\x1b[K");
      console.log(`[${label}] ${text}`);
    },
  };
};

// ---------- upload setup ----------
const clean = (s) =>
  String(s || "")
    .replace(/[^a-zA-Z0-9_-]/g, "_")
    .slice(0, 50) || "misc";

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    try {
      const dir = safeJoin(BASE_DIR, cleanPath(req.body.folder) || "misc");
      fs.mkdirSync(dir, { recursive: true });
      cb(null, dir);
    } catch (err) {
      cb(err);
    }
  },
  filename: (req, file, cb) => cb(null, `${Date.now()}.zip`),
});

const upload = multer({
  storage,
  limits: { fileSize: 200 * 1024 * 1024 }, // 200 MB zip
});

// Counts bytes as they arrive and prints a live bar with speed
const trackUpload = (req, res, next) => {
  const total = Number(req.headers["content-length"]) || 0;
  const from = req.ip;
  const start = Date.now();
  const rep = makeReporter("upload");
  let received = 0;
  let finished = false;

  req.on("data", (chunk) => {
    received += chunk.length;
    const secs = Math.max((Date.now() - start) / 1000, 0.001);
    const speed = received / 1048576 / secs;
    const pct = total ? (received / total) * 100 : 0;
    rep.update(
      pct,
      `${mb(received)}${total ? "/" + mb(total) : ""} MB  ${speed.toFixed(1)} MB/s  from ${from}`,
    );
  });

  req.on("end", () => {
    finished = true;
    const secs = Math.max((Date.now() - start) / 1000, 0.001);
    rep.finish(
      `done: ${mb(received)} MB in ${secs.toFixed(1)}s (${(received / 1048576 / secs).toFixed(1)} MB/s)`,
    );
  });

  res.on("close", () => {
    if (!finished) {
      rep.finish(
        `aborted at ${mb(received)}${total ? "/" + mb(total) : ""} MB`,
      );
    }
  });

  next();
};

// Unpacks a zip safely, reports progress, never calls chmod
const safeExtract = (zipPath, outDir, onProgress) =>
  new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true, autoClose: true }, (err, zf) => {
      if (err) return reject(err);

      const total = zf.entryCount;
      if (total > MAX_ENTRIES) {
        zf.close();
        return reject(new Error("too many files in zip"));
      }

      const root = path.resolve(outDir) + path.sep;
      let done = 0;
      let bytes = 0;
      const fail = (e) => {
        zf.close();
        reject(e);
      };

      zf.on("error", fail);
      zf.on("end", () => resolve({ count: done }));

      zf.on("entry", async (entry) => {
        try {
          const type = (entry.externalFileAttributes >>> 16) & 0o170000;
          if (type === 0o120000) throw new Error("symlinks are not allowed");

          bytes += entry.uncompressedSize;
          if (bytes > MAX_UNZIPPED)
            throw new Error("zip is too large when unpacked");

          const target = path.resolve(outDir, entry.fileName);
          if (!target.startsWith(root)) throw new Error("unsafe path in zip");

          if (entry.fileName.endsWith("/")) {
            await fsp.mkdir(target, { recursive: true });
          } else {
            await fsp.mkdir(path.dirname(target), { recursive: true });
            const stream = await new Promise((res, rej) =>
              zf.openReadStream(entry, (e, s) => (e ? rej(e) : res(s))),
            );
            await pipeline(stream, fs.createWriteStream(target));
          }

          done++;
          onProgress(done, total);
          zf.readEntry();
        } catch (e) {
          fail(e);
        }
      });

      zf.readEntry();
    });
  });

// ---------- app ----------
const app = express();

app.use(helmet());
app.use(
  cors({
    origin: ["http://localhost", "http://localhost:5173"],
    credentials: true,
    allowedHeaders: ["Content-Type", "Authorization"],
    exposedHeaders: ["X-Total-Size"],
  }),
);
app.use(express.json());
app.use(cookieParser());

// ---------- auth middleware (cookie OR Bearer token) ----------
const requireAuth = (req, res, next) => {
  const header = req.headers.authorization || "";
  const token =
    req.cookies.token ||
    (header.startsWith("Bearer ") ? header.slice(7) : null);

  if (!token) return res.status(401).json({ message: "not logged in" });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.clearCookie("token", COOKIE);
    return res.status(401).json({ message: "session expired, log in again" });
  }
};

// ---------- routes ----------
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { message: "too many attempts, try again later" },
});

app.post("/login", loginLimiter, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({
      flag: "field_miss",
      message: "provide both username and password",
    });
  }

  if (
    username === process.env.ADMIN_USER &&
    password === process.env.ADMIN_PASS
  ) {
    const token = jwt.sign(
      { username, role: "admin" },
      process.env.JWT_SECRET,
      { expiresIn: "1d" },
    );
    res.cookie("token", token, { ...COOKIE, maxAge: ONE_DAY });
    console.log(`[login ] success for ${username} from ${req.ip}`);
    return res.json({
      flag: "success",
      message: "login success",
      username,
      token,
    });
  }

  console.log(`[login ] FAILED attempt from ${req.ip}`);
  return res.status(401).json({
    flag: "not_tharun",
    message: "username or password not correct",
  });
});

app.get("/me", requireAuth, (req, res) => {
  res.json({ username: req.user.username, role: req.user.role });
});

app.post("/logout", (req, res) => {
  res.clearCookie("token", COOKIE);
  res.json({ flag: "success" });
});

// requireAuth -> trackUpload -> multer -> unpack
app.get("/space", requireAuth, spaceRoute);
app.post(
  "/upload",
  requireAuth,
  checkSpace,
  trackUpload,
  upload.single("file"),
  async (req, res) => {
    if (!req.file) return res.status(400).json({ message: "no file" });

    const zipPath = req.file.path;
    const outDir = path.dirname(zipPath); // the folder the user picked, e.g. trips/goa
    const started = Date.now();
    const rep = makeReporter("unzip ");

    try {
      await fsp.mkdir(outDir, { recursive: true });

      const { count } = await safeExtract(zipPath, outDir, (d, t) =>
        rep.update((d / t) * 100, `${d}/${t} files`, d === t),
      );

      await fsp.unlink(zipPath); // delete the .zip
      rep.finish(
        `done in ${((Date.now() - started) / 1000).toFixed(1)}s -> ${outDir}`,
      );
      res.json({ flag: "success", saved: outDir, files: count });
    } catch (err) {
      console.error(`\n[unzip ] failed: ${err.message}`);
      await fsp.unlink(zipPath).catch(() => {});
      res.status(400).json({ message: "invalid or unsafe zip" });
    }
  },
);

// recursive "ls": [{ path, size }]
const walk = async (dir, base = dir) => {
  const out = [];
  for (const e of await fsp.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...(await walk(full, base)));
    else if (e.isFile()) {
      const { size } = await fsp.stat(full);
      out.push({
        path: path.relative(base, full).split(path.sep).join("/"),
        size,
      });
    }
  }
  return out;
};

// folder names are already cleaned on upload, so clean() keeps them unchanged
// and also blocks "../" tricks
const folderPath = (name) => path.join(BASE_DIR, clean(name));

// ---------- folder viewer ----------
// "trips//goa/../x" -> "trips/goa/x"  (no "..", no empty parts; dots in file names are kept)
const relPath = (p) => {
  const s = String(p || "");
  if (s.includes("\0")) throw new Error("bad path");
  return s
    .split(/[\\/]+/)
    .filter((x) => x && x !== "." && x !== "..")
    .join("/");
};

// list ONE level: subfolders + files
app.get("/browse", requireAuth, async (req, res) => {
  try {
    const rel = relPath(req.query.path);
    const dir = safeJoin(BASE_DIR, rel);
    const entries = await fsp.readdir(dir, { withFileTypes: true });

    const folders = [];
    const files = [];
    for (const e of entries) {
      if (e.name.startsWith(".")) continue;
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        folders.push({ name: e.name, path: childRel });
      } else if (e.isFile()) {
        const { size } = await fsp.stat(path.join(dir, e.name));
        files.push({ name: e.name, path: childRel, size });
      }
    }
    folders.sort((a, b) => a.name.localeCompare(b.name));
    files.sort((a, b) => a.name.localeCompare(b.name));

    // parent: null at the root, "" means "go to root"
    const parent = rel
      ? rel.includes("/")
        ? rel.slice(0, rel.lastIndexOf("/"))
        : ""
      : null;

    res.json({ path: rel, parent, folders, files });
  } catch {
    res.status(404).json({ message: "folder not found" });
  }
});

// download ONE file
app.get("/file", requireAuth, async (req, res) => {
  try {
    const full = safeJoin(BASE_DIR, relPath(req.query.path));
    const st = await fsp.stat(full);
    if (!st.isFile()) throw new Error("not a file");
    res.download(full, path.basename(full));
  } catch {
    res.status(404).json({ message: "file not found" });
  }
});

// zip only the picked files/folders (all from the same folder)
app.post("/zip-select", requireAuth, async (req, res) => {
  let items = [];
  try {
    const list = Array.isArray(req.body.paths) ? req.body.paths : [];
    if (!list.length || list.length > 500) throw new Error("bad selection");

    const seen = new Set();
    for (const p of list) {
      const rel = relPath(p);
      if (!rel) throw new Error("bad path");
      const full = safeJoin(BASE_DIR, rel);
      const name = path.basename(full);
      if (seen.has(name)) continue;
      seen.add(name);

      const st = await fsp.stat(full);
      if (st.isDirectory()) {
        const files = await walk(full);
        items.push({
          full,
          name,
          dir: true,
          files, // CHANGED: keep the file list for folders
          size: files.reduce((s, f) => s + f.size, 0),
        });
      } else if (st.isFile()) {
        items.push({ full, name, dir: false, size: st.size });
      }
    }
    if (!items.length) throw new Error("nothing to zip");
  } catch {
    return res.status(404).json({ message: "selection not found" });
  }

  const totalSize = items.reduce((s, i) => s + i.size, 0);
  const rep = makeReporter("download");
  const start = Date.now();
  let sent = 0;
  let finished = false;

  console.log(
    `[download] ${items.length} selected item(s), ${mb(totalSize)} MB -> ${req.ip}`,
  );

  res.setHeader("Content-Type", "application/zip");
  res.setHeader("X-Total-Size", String(totalSize));

  const archive = archiver("zip", { zlib: { level: 0 } });
  archive.on("data", (chunk) => {
    sent += chunk.length;
    const secs = Math.max((Date.now() - start) / 1000, 0.001);
    const pct = totalSize ? Math.min((sent / totalSize) * 100, 99) : 0;
    rep.update(
      pct,
      `${mb(sent)}/${mb(totalSize)} MB  ${(sent / 1048576 / secs).toFixed(1)} MB/s  to ${req.ip}`,
    );
  });
  archive.on("end", () => {
    finished = true;
    rep.finish(
      `done: ${mb(sent)} MB in ${((Date.now() - start) / 1000).toFixed(1)}s`,
    );
  });
  archive.on("error", (err) => {
    console.error("\n[download] failed:", err.message);
    res.destroy(err);
  });
  res.on("close", () => {
    if (!finished) {
      rep.finish(`cancelled at ${mb(sent)} MB`);
      archive.abort();
    }
  });

  archive.pipe(res);
  // CHANGED: add files one by one (no folder entries in the zip)
  for (const it of items) {
    if (it.dir) {
      for (const f of it.files) {
        archive.file(path.join(it.full, f.path), {
          name: `${it.name}/${f.path}`,
        });
      }
    } else {
      archive.file(it.full, { name: it.name });
    }
  }
  archive.finalize();
});

// ---------- delete (password -> short-lived pass -> delete) ----------
const deleteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { message: "too many attempts, try again later" },
});

const safeEqual = (a, b) => {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};

// step 1: check the password again, hand back a 5 minute delete pass
// (403, not 401, on purpose: the app logs you out on 401)
app.post("/delete-auth", requireAuth, deleteLimiter, (req, res) => {
  const { password } = req.body || {};
  if (
    !password ||
    !process.env.ADMIN_PASS ||
    !safeEqual(password, process.env.ADMIN_PASS)
  ) {
    console.log(`[delete] wrong password from ${req.ip}`);
    return res.status(403).json({ message: "wrong password" });
  }
  const deleteToken = jwt.sign(
    { purpose: "delete", username: req.user.username },
    process.env.JWT_SECRET,
    { expiresIn: "5m" },
  );
  res.json({ deleteToken });
});

// step 2: delete the picked files/folders
app.post("/delete", requireAuth, async (req, res) => {
  try {
    const pass = jwt.verify(
      String(req.body.deleteToken || ""),
      process.env.JWT_SECRET,
    );
    if (pass.purpose !== "delete" || pass.username !== req.user.username) {
      throw new Error("bad pass");
    }
  } catch {
    return res
      .status(403)
      .json({ message: "password check expired, try again" });
  }

  const list = Array.isArray(req.body.paths) ? req.body.paths : [];
  if (!list.length || list.length > 500) {
    return res.status(400).json({ message: "bad selection" });
  }

  const targets = [];
  try {
    for (const p of list) {
      const rel = relPath(p);
      if (!rel) throw new Error("cannot delete the root folder");
      targets.push({ rel, full: safeJoin(BASE_DIR, rel) });
    }
  } catch (err) {
    return res.status(400).json({ message: err.message || "bad path" });
  }

  // CHANGED: also count individual files (the app plays one sound per file)
  let deleted = 0;
  let files = 0;
  const failed = [];
  for (const t of targets) {
    try {
      const st = await fsp.lstat(t.full).catch(() => null);
      const n = !st ? 0 : st.isDirectory() ? (await walk(t.full)).length : 1;
      await fsp.rm(t.full, { recursive: true, force: true });
      deleted++;
      files += n;
      console.log(`[delete] ${t.rel} by ${req.user.username} from ${req.ip}`);
    } catch (err) {
      failed.push(t.rel);
      console.error(`[delete] failed ${t.rel}: ${err.message}`);
    }
  }

  res.json({ flag: "success", deleted, files, failed });
});

// 1. list the folders (old, the app no longer uses it)
app.get("/folders", requireAuth, async (req, res) => {
  const entries = await fsp
    .readdir(BASE_DIR, { withFileTypes: true })
    .catch(() => []);
  res.json({
    folders: entries.filter((e) => e.isDirectory()).map((e) => e.name),
  });
});

// 2. ls of one folder (old, the app no longer uses it)
app.get("/folders/:name", requireAuth, async (req, res) => {
  const dir = folderPath(req.params.name);
  try {
    const files = await walk(dir);
    res.json({
      name: path.basename(dir),
      files,
      totalSize: files.reduce((s, f) => s + f.size, 0),
    });
  } catch {
    res.status(404).json({ message: "folder not found" });
  }
});

// 3. stream a folder as a zip: /zip?path=trips/goa  (or old /download/:name)
app.get(["/download/:name", "/zip"], requireAuth, async (req, res) => {
  let dir;
  let files;
  try {
    dir =
      req.query.path !== undefined
        ? safeJoin(BASE_DIR, relPath(req.query.path))
        : folderPath(req.params.name);
    files = await walk(dir);
  } catch {
    return res.status(404).json({ message: "folder not found" });
  }

  const totalSize = files.reduce((s, f) => s + f.size, 0);
  const name = path.basename(dir);
  const rep = makeReporter("download");
  const start = Date.now();
  let sent = 0;
  let finished = false;

  console.log(
    `[download] ${name} (${files.length} files, ${mb(totalSize)} MB) -> ${req.ip}`,
  );

  res.setHeader("Content-Type", "application/zip");
  res.setHeader("X-Total-Size", String(totalSize)); // the app uses this for its % bar

  const archive = archiver("zip", { zlib: { level: 0 } }); // store only
  archive.on("data", (chunk) => {
    sent += chunk.length;
    const secs = Math.max((Date.now() - start) / 1000, 0.001);
    const pct = totalSize ? Math.min((sent / totalSize) * 100, 99) : 0;
    rep.update(
      pct,
      `${mb(sent)}/${mb(totalSize)} MB  ${(sent / 1048576 / secs).toFixed(1)} MB/s  to ${req.ip}`,
    );
  });
  archive.on("end", () => {
    finished = true;
    const secs = Math.max((Date.now() - start) / 1000, 0.001);
    rep.finish(
      `done: ${mb(sent)} MB in ${secs.toFixed(1)}s (${(sent / 1048576 / secs).toFixed(1)} MB/s)`,
    );
  });
  archive.on("error", (err) => {
    console.error("\n[download] failed:", err.message);
    res.destroy(err);
  });
  res.on("close", () => {
    if (!finished) {
      rep.finish(`cancelled at ${mb(sent)} MB`);
      archive.abort();
    }
  });

  archive.pipe(res);
  // CHANGED: add files one by one (no folder entries in the zip)
  for (const f of files) {
    archive.file(path.join(dir, f.path), { name: f.path });
  }
  archive.finalize();
});

// ---------- error handler ----------
app.use((err, req, res, next) => {
  console.error(err);
  if (err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ message: "file too large (max 200 MB)" });
  }
  res.status(500).json({ message: "server error" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`backend started at http://localhost:${PORT}`);
  console.log(`saving uploads to: ${BASE_DIR}`);
});
