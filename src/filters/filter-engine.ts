import type { App, DataAdapter } from "obsidian";
import type {
  FilterDecision,
  FilterMode,
  FilterRule,
  HttpMethod,
} from "./types";
import type { ParsedRules } from "./rules-file";
import { checkFolderFilter } from "./folder-filter";
import { checkDocumentNameFilter } from "./document-name-filter";
import { checkGlobalTags, checkTagFilter } from "./tag-filter";
import { checkKeywordFilter } from "./keyword-filter";
import { loadRulesFile } from "./rules-file";

export class FilterEngine {
  /** Rules loaded from access-rules.conf */
  fileRules: ParsedRules | null = null;

  constructor(private app: App) {}

  /**
   * Check if the HTTP method is allowed by the rule.
   * If rule has no methods restriction, all methods are allowed.
   */
  private methodAllowed(
    rule: FilterRule | undefined,
    method: string,
  ): boolean {
    if (!rule?.methods || rule.methods.length === 0) return true;
    return rule.methods.includes(method.toUpperCase() as HttpMethod);
  }

  /** Why the last reload failed; while set, every file is denied. */
  rulesError: string | null = null;

  /**
   * Reload rules from access-rules.conf. Called after UI edits or manual changes.
   * A file that exists but cannot be read or parsed denies everything until a
   * reload succeeds; a missing file means no rules.
   */
  async reloadRules(
    adapter: DataAdapter,
    pluginDir: string,
  ): Promise<void> {
    try {
      const result = await loadRulesFile(adapter, pluginDir);
      // A file gone missing does not clear an earlier failure.
      if (!result && this.rulesError) return;
      this.fileRules = result?.grouped ?? null;
      this.rulesError = null;
    } catch (err) {
      this.fileRules = null;
      this.rulesError = err instanceof Error ? err.message : String(err);
      console.error("[REST API] access-rules.conf unusable, denying all access:", err);
    }
  }

  /**
   * Evaluate a single file path against the filter chain.
   * Rules come from access-rules.conf (fileRules).
   * Order: folder -> document-name -> tag -> keyword -> default policy.
   * Only rules that apply to `method` take part, so a rule scoped to other
   * methods never shadows a later one.
   */
  async evaluateFile(
    filePath: string,
    settings: {
      defaultPolicy: FilterMode;
      globalAllowTag: string;
      globalDenyTag: string;
    },
    method?: string,
  ): Promise<FilterDecision> {
    if (this.rulesError) {
      return { allowed: false, reason: `access-rules.conf unusable: ${this.rulesError}` };
    }

    // 0. Global tags — highest priority, checked BEFORE all other rules.
    //    #ai-deny always denies (even if folder/name would allow).
    //    #ai-allow always allows (even if folder/name would deny).
    const globalTagResult = checkGlobalTags(
      filePath,
      this.app.metadataCache,
      this.app.vault,
      settings.globalAllowTag,
      settings.globalDenyTag,
    );
    if (globalTagResult) {
      return globalTagResult;
    }

    if (this.fileRules) {
      const applies = (rules: FilterRule[]) =>
        method ? rules.filter((rule) => this.methodAllowed(rule, method)) : rules;
      const folder = applies(this.fileRules.folder);
      const name = applies(this.fileRules.name);
      const tag = applies(this.fileRules.tag);
      const keyword = applies(this.fileRules.keyword);

      const result =
        (folder.length > 0 ? checkFolderFilter(filePath, folder) : null) ??
        (name.length > 0 ? checkDocumentNameFilter(filePath, name) : null) ??
        (tag.length > 0
          ? checkTagFilter(filePath, tag, this.app.metadataCache, this.app.vault)
          : null) ??
        (keyword.length > 0
          ? await checkKeywordFilter(filePath, keyword, this.app.vault)
          : null);
      if (result) return result;
    }

    // Default policy
    return {
      allowed: settings.defaultPolicy === "allow",
      reason: `Default policy: ${settings.defaultPolicy}`,
    };
  }

  /**
   * Filter an array of vault paths, returning only allowed paths.
   * Used for directory listing and search result post-filtering.
   */
  async filterPaths(paths: string[], settings: any): Promise<string[]> {
    const results = await Promise.all(
      paths.map(async (p) => {
        const decision = await this.evaluateFile(p, settings, "GET");
        return decision.allowed ? p : null;
      }),
    );
    return results.filter((p): p is string => p !== null);
  }

  /**
   * Filter search results array, stripping denied files.
   * Works with both simple search (filename field) and JSON search.
   */
  async filterSearchResults(
    results: any[],
    settings: any,
  ): Promise<any[]> {
    const filtered = await Promise.all(
      results.map(async (item) => {
        const path = item.filename ?? item.path;
        if (!path) return item; // No path to filter
        const decision = await this.evaluateFile(path, settings, "GET");
        return decision.allowed ? item : null;
      }),
    );
    return filtered.filter((item) => item !== null);
  }
}
