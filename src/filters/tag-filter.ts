import type { CachedMetadata, TAbstractFile } from "obsidian";
import type { FilterRule, FilterDecision } from "./types";

/** The slices of Obsidian's Vault and MetadataCache the tag filters read through. */
export interface TagVault {
  getAbstractFileByPath(path: string): TAbstractFile | null;
}
export interface TagMetadataCache {
  getFileCache(file: TAbstractFile): CachedMetadata | null;
}

type TagResult =
  | { status: "found"; tags: string[] }
  | { status: "file_not_found" }
  | { status: "cache_unavailable" };

/**
 * Collect all tags from a file's cached metadata.
 * Returns a discriminated result:
 *   - "file_not_found" when the file doesn't exist in vault (e.g. POST creating new file)
 *   - "cache_unavailable" when file exists but MetadataCache has no entry
 *   - "found" with lowercase tags array when cache is available
 */
function collectFileTags(
  filePath: string,
  metadataCache: TagMetadataCache,
  vault: TagVault,
): TagResult {
  const file = vault.getAbstractFileByPath(filePath);
  if (!file) return { status: "file_not_found" };

  const cache = metadataCache.getFileCache(file);
  if (!cache) return { status: "cache_unavailable" };

  const tags: string[] = [];

  // From inline tags
  if (cache.tags) {
    for (const tc of cache.tags) {
      tags.push(tc.tag);
    }
  }

  // From frontmatter tags (add # prefix). Obsidian accepts a list or a single
  // string of comma- or space-separated tags.
  const fm: unknown = cache.frontmatter?.tags;
  const fmTags = Array.isArray(fm) ? fm : typeof fm === "string" ? fm.split(/[,\s]+/) : [];
  for (const t of fmTags) {
    if (typeof t !== "string" || !t.trim()) continue;
    const tag = t.trim();
    tags.push(tag.startsWith("#") ? tag : `#${tag}`);
  }

  return { status: "found", tags: tags.map((t) => t.toLowerCase()) };
}

/**
 * Check global tags (#ai-deny, #ai-allow) ONLY.
 * Runs before every other filter. The deny tag beats the allow tag.
 * Returns a FilterDecision if a global tag matches, null otherwise.
 */
export function checkGlobalTags(
  filePath: string,
  metadataCache: TagMetadataCache,
  vault: TagVault,
  globalAllowTag: string,
  globalDenyTag: string,
): FilterDecision | null {
  const result = collectFileTags(filePath, metadataCache, vault);

  // No file yet (a create): no tags, so the other rules decide.
  if (result.status === "file_not_found") {
    return null;
  }

  // The file exists but its tags are not cached yet: deny rather than guess.
  if (result.status === "cache_unavailable") {
    if (globalDenyTag || globalAllowTag) {
      return {
        allowed: false,
        reason: "Tag cache unavailable, denied (global tags configured)",
        filterType: "tag",
      };
    }
    return null;
  }

  const lowerTags = result.tags;

  // The deny tag beats everything, including the allow tag.
  if (globalDenyTag && lowerTags.includes(globalDenyTag.toLowerCase())) {
    return {
      allowed: false,
      reason: `Global deny tag "${globalDenyTag}" present`,
      filterType: "tag",
    };
  }

  // The allow tag beats every rule.
  if (globalAllowTag && lowerTags.includes(globalAllowTag.toLowerCase())) {
    return {
      allowed: true,
      reason: `Global allow tag "${globalAllowTag}" present`,
      filterType: "tag",
    };
  }

  return null;
}

/**
 * Check a vault file's tags against custom tag filter rules using Obsidian's MetadataCache.
 * Reads only cached metadata, never the file.
 * Runs after the folder and name rules.
 * Returns a FilterDecision if a rule matches, null otherwise.
 */
export function checkTagFilter(
  filePath: string,
  rules: FilterRule[],
  metadataCache: TagMetadataCache,
  vault: TagVault,
): FilterDecision | null {
  const result = collectFileTags(filePath, metadataCache, vault);

  // No file yet (a create): no tags, so the other rules decide.
  if (result.status === "file_not_found") {
    return null;
  }

  // The file exists but its tags are not cached yet: deny rather than guess.
  if (result.status === "cache_unavailable") {
    return {
      allowed: false,
      reason: "Tag cache unavailable, denied (tag rules configured)",
      filterType: "tag",
    };
  }

  const lowerTags = result.tags;

  // Custom tag rules
  for (const rule of rules) {
    if (!rule.enabled) continue;

    let matched = false;

    if (rule.pattern.includes("+")) {
      // #draft+#internal matches only when every listed tag is present.
      const requiredTags = rule.pattern.split("+").map((t) => t.trim().toLowerCase());
      matched = requiredTags.every((rt) => lowerTags.some((t) => t === rt));
    } else {
      const ruleTag = rule.pattern.toLowerCase();
      matched = lowerTags.some((t) => t === ruleTag);
    }

    if (matched) {
      return {
        allowed: rule.mode === "allow",
        reason: `Tag filter: ${rule.mode} by tag "${rule.pattern}"`,
        matchedRule: rule,
        filterType: "tag",
      };
    }
  }

  return null;
}
