import type { TAbstractFile } from "obsidian";
import type { FilterRule, FilterDecision } from "./types";

/** The slice of Obsidian's Vault this filter reads through. */
export interface KeywordVault {
  getAbstractFileByPath(path: string): TAbstractFile | null;
  cachedRead(file: TAbstractFile): Promise<string>;
}

/**
 * Scan file content for keywords/patterns using vault.cachedRead().
 * Returns a FilterDecision if a rule matches, null otherwise.
 * A file that cannot be read is denied.
 */
export async function checkKeywordFilter(
  filePath: string,
  rules: FilterRule[],
  vault: KeywordVault,
): Promise<FilterDecision | null> {
  const file = vault.getAbstractFileByPath(filePath);
  if (!file) return null;

  let content: string;

  try {
    content = await vault.cachedRead(file);
  } catch {
    return {
      allowed: false,
      reason: "File read error",
      filterType: "keyword",
    };
  }

  try {
    for (const rule of rules) {
      if (!rule.enabled) continue;

      let matched = false;

      if (rule.isRegex) {
        try {
          matched = new RegExp(rule.pattern, rule.regexFlags).test(content);
        } catch {
          continue;
        }
      } else {
        matched = content.indexOf(rule.pattern) !== -1;
      }

      if (matched) {
        return {
          allowed: rule.mode === "allow",
          reason: `Keyword filter: ${rule.mode} by pattern "${rule.pattern}"`,
          matchedRule: rule,
          filterType: "keyword",
        };
      }
    }

    return null;
  } finally {
    content = null;
  }
}
