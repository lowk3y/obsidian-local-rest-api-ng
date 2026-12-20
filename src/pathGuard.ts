import express from "express";
import { SecurityErrorCode } from "./constants";

const PATH_ROUTES = ["/vault/", "/open/"];

/**
 * Why a vault path is refused, or null when it is fine.
 * `..` is refused as a path segment, so `notes..md` stays a valid name.
 */
export function vaultPathProblem(
  vaultPath: string,
  configDir: string,
): "traversal" | "config-dir" | null {
  // A backslash is a separator on Windows but not to the filter, so the two could disagree: refuse it.
  if (vaultPath.includes("\0") || vaultPath.includes("\\")) return "traversal";
  const segments = vaultPath.split("/").filter((s) => s && s !== ".");
  if (segments.includes("..")) return "traversal";
  // Case-insensitive: macOS and Windows vaults resolve `.OBSIDIAN` to the config dir.
  // Windows drops trailing dots and spaces, so `.obsidian.` is the same directory.
  const first = segments[0]?.replace(/[. ]+$/, "").toLowerCase();
  if (first && first === configDir.toLowerCase()) return "config-dir";
  return null;
}

/**
 * Always-on guard for every route that takes a vault path, whether the
 * security filter is on or off. The config dir holds this plugin's own
 * data.json and access-rules.conf, so it is never reachable over the API.
 */
export function createPathGuard(
  getConfigDir: () => string,
): express.RequestHandler {
  return (req, res, next) => {
    const prefix = PATH_ROUTES.find((p) => req.path.startsWith(p));
    if (!prefix) return next();

    let vaultPath: string;
    try {
      vaultPath = decodeURIComponent(req.path.slice(prefix.length));
    } catch {
      res.status(400).json({ message: "Bad request", errorCode: 40000 });
      return;
    }

    const problem = vaultPathProblem(vaultPath, getConfigDir());
    if (problem === "traversal") {
      res.status(400).json({ message: "Bad request", errorCode: 40000 });
      return;
    }
    if (problem === "config-dir") {
      res.status(403).json({ message: "Access denied", errorCode: SecurityErrorCode.AccessDenied });
      return;
    }
    next();
  };
}
