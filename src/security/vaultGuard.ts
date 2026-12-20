import { AsyncLocalStorage } from "async_hooks";
import type { App } from "obsidian";
import { FilterEngine } from "../filters/filter-engine";
import type { FilterDecision, FilterMode, HttpMethod } from "../filters/types";
import type { AuditLogger } from "../audit/audit-logger";

export const SECURITY_FILTER_DEFAULTS: {
  securityFilterEnabled: boolean;
  defaultPolicy: FilterMode;
  readOnlyMode: boolean;
  globalAllowTag: string;
  globalDenyTag: string;
} = {
  securityFilterEnabled: true,
  defaultPolicy: "deny",
  readOnlyMode: false,
  globalAllowTag: "#ai-allow",
  globalDenyTag: "#ai-deny",
};

export enum SecurityErrorCode {
  AccessDenied = 40300,
  WriteOperationDenied = 40301,
}

export type SecuritySettings = Partial<typeof SECURITY_FILTER_DEFAULTS>;

/** A vault path and the rule method it is judged under. */
export type Access = [path: string, method: HttpMethod];

export class AccessDeniedError extends Error {
  constructor(
    readonly errorCode: SecurityErrorCode,
    readonly path: string,
  ) {
    super(`Access denied: ${path}`);
  }
}

// Set while an MCP tool runs, so a denial can name its door.
const mcpCall = new AsyncLocalStorage<true>();

export function runAsMcp<T>(fn: () => Promise<T>): Promise<T> {
  return mcpCall.run(true, fn);
}

/** The fork's access rules and read-only switch, applied by VaultOperations to
 *  every vault read and write, so REST and MCP share one gate. */
export class VaultGuard {
  readonly engine: FilterEngine;
  audit: AuditLogger | null = null;

  constructor(
    app: App,
    private readonly settings: SecuritySettings,
  ) {
    this.engine = new FilterEngine(app);
  }

  // A missing value means its default, never "off".
  private get enabled(): boolean {
    return this.settings.securityFilterEnabled ?? SECURITY_FILTER_DEFAULTS.securityFilterEnabled;
  }

  /** Throw AccessDeniedError unless every access is allowed. Read-only mode
   *  applies whether or not filtering is enabled. */
  async check(op: string, ...accesses: Access[]): Promise<void> {
    for (const [path, method] of accesses) {
      if (method !== "GET") this.assertWritable(op, path, method);
    }
    if (!this.enabled) return;
    for (const [path, method] of accesses) {
      const decision = await this.judge(path, method);
      if (!decision.allowed) {
        this.deny(op, path, method, `${decision.filterType ?? "default policy"}: ${decision.reason}`, SecurityErrorCode.AccessDenied);
      }
    }
  }

  /** The read-only half of check, for callers that cannot await. */
  assertWritable(op: string, path: string, method: HttpMethod = "POST"): void {
    if (this.settings.readOnlyMode ?? SECURITY_FILTER_DEFAULTS.readOnlyMode) {
      this.deny(op, path, method, "read-only mode", SecurityErrorCode.WriteOperationDenied);
    }
  }

  /** The items whose path may be read. One audit line names what was dropped. */
  async readable<T>(op: string, items: T[], pathOf: (item: T) => string): Promise<T[]> {
    if (!this.enabled) return items;
    const allowed = await Promise.all(items.map(async (item) => (await this.judge(pathOf(item), "GET")).allowed));
    const dropped = items.filter((_, i) => !allowed[i]).map(pathOf);
    if (dropped.length > 0) {
      this.audit?.logError({
        level: "warn",
        message: `${dropped.length} denied item(s) dropped, door: ${this.door()}, op: ${op}`,
        method: "GET",
        path: dropped.join(" "),
        statusCode: 200,
      });
    }
    return items.filter((_, i) => allowed[i]);
  }

  // Fail closed: a rule that throws denies.
  private async judge(path: string, method: HttpMethod): Promise<FilterDecision> {
    const s = this.settings;
    try {
      return await this.engine.evaluateFile(
        path,
        {
          defaultPolicy: s.defaultPolicy ?? SECURITY_FILTER_DEFAULTS.defaultPolicy,
          globalAllowTag: s.globalAllowTag ?? SECURITY_FILTER_DEFAULTS.globalAllowTag,
          globalDenyTag: s.globalDenyTag ?? SECURITY_FILTER_DEFAULTS.globalDenyTag,
        },
        method,
      );
    } catch (error) {
      return { allowed: false, reason: `filter error: ${error instanceof Error ? error.message : String(error)}` };
    }
  }

  private door(): "mcp" | "rest" {
    return mcpCall.getStore() ? "mcp" : "rest";
  }

  private deny(op: string, path: string, method: HttpMethod, reason: string, code: SecurityErrorCode): never {
    this.audit?.logError({
      level: "warn",
      message: `access denied by ${reason}, door: ${this.door()}, op: ${op}`,
      method,
      path,
      statusCode: 403,
    });
    throw new AccessDeniedError(code, path);
  }
}
