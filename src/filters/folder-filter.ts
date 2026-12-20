import { minimatch } from "minimatch";
import type { FilterRule, FilterDecision } from "./types";

/**
 * Check a vault-relative file path against folder filter rules.
 * The pattern is matched against the whole path, not only its folder.
 * This means "Notes/**" matches both "Notes/file.md" and "Notes/sub/file.md".
 * Returns a FilterDecision if a rule matches, null otherwise.
 */
export function checkFolderFilter(
  filePath: string,
  rules: FilterRule[],
): FilterDecision | null {
  for (const rule of rules) {
    if (!rule.enabled) continue;

    let matched = false;

    if (rule.isRegex) {
      try {
        matched = new RegExp(rule.pattern, rule.regexFlags).test(filePath);
      } catch {
        continue;
      }
    } else {
      // Match the full path, so "Notes/**" matches "Notes/file.md".
      matched = minimatch(filePath, rule.pattern, { dot: true });
    }

    if (matched) {
      return {
        allowed: rule.mode === "allow",
        reason: `Folder filter: ${rule.mode} by pattern "${rule.pattern}"`,
        matchedRule: rule,
        filterType: "folder",
      };
    }
  }

  return null;
}
