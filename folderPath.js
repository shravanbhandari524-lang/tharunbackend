import path from "path";

const MAX_DEPTH = 4;
const MAX_SEGMENT = 50;

// "trips/goa" -> "trips/goa"
// "../etc//x y" -> "etc/x_y"
// ""          -> ""
export const cleanPath = (input) => {
  const parts = String(input || "")
    .split(/[\\/]+/)
    .map((p) => p.trim())
    .filter((p) => p && p !== "." && p !== "..")
    .map((p) => p.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, MAX_SEGMENT))
    .filter(Boolean)
    .slice(0, MAX_DEPTH);
  return parts.join("/");
};

// Joins base + rel and throws if the result escapes base
export const safeJoin = (base, rel = "") => {
  const root = path.resolve(base);
  const target = path.resolve(root, rel);
  if (target !== root && !target.startsWith(root + path.sep)) {
    throw new Error("path escapes base folder");
  }
  return target;
};
