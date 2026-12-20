import { AsyncLocalStorage } from "async_hooks";
import type { App } from "obsidian";
import { FilterEngine } from "../filters/filter-engine";
import type { FilterDecision, FilterMode, HttpMethod } from "../filters/types";
import type { AuditLogger } from "../audit/audit-logger";
import { onDiskAccessFor, PATH_ESCAPES_VAULT_MESSAGE, PathTraversalError, vaultPathResolver } from "../vaultPath";

import { SECURITY_FILTER_DEFAULTS } from "./defaults";

export { SECURITY_FILTER_DEFAULTS };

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
    // The path stays out of the message: the caller may not have named it (the active file).
    super("Access denied");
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
    private readonly app: App,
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
    const landsAt = this.resolver();
    for (const [path, method] of accesses) {
      const decision = await this.judge(path, method, landsAt);
      if (decision === null) {
        this.log(op, path, method, "path landing outside the vault", 400);
        throw new PathTraversalError(`Path ${PATH_ESCAPES_VAULT_MESSAGE}.`);
      }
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

  /** A command's effects are outside the file rules, so running one needs its own setting. */
  assertCommandAllowed(commandId: string): void {
    this.assertWritable("command", commandId);
    if (this.enabled && !(this.settings.allowCommands ?? SECURITY_FILTER_DEFAULTS.allowCommands)) {
      this.deny("command", commandId, "POST", "allowCommands off", SecurityErrorCode.AccessDenied);
    }
  }

  /** The items whose path may be read. One audit line names what was dropped. */
  async readable<T>(op: string, items: T[], pathOf: (item: T) => string): Promise<T[]> {
    if (!this.enabled) return items;
    const allowed = await this.mayRead(items.map(pathOf));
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

  /** The paths that may be read, without a log line: for links and event
   *  payloads, where a line per item would drown the log. */
  async allowedPaths(paths: string[]): Promise<string[]> {
    if (!this.enabled) return paths;
    const allowed = await this.mayRead(paths);
    return paths.filter((_, i) => allowed[i]);
  }

  /** Called by every public registry that adds a remote door (routes, MCP tools,
   *  resources, prompts, events, sub-resources, state): extensions bypass the access
   *  rules, so they stay off unless the owner allows them. This is a cooperation
   *  boundary for well-behaved extensions; an in-process plugin that monkeypatches
   *  these objects is out of scope. */
  assertExtensionsAllowed(): void {
    if (!(this.settings.allowUnfilteredExtensions ?? SECURITY_FILTER_DEFAULTS.allowUnfilteredExtensions)) {
      throw new Error("Extensions are off: they bypass the access rules. Turn on allowUnfilteredExtensions to allow them.");
    }
  }

  /** An informational audit line, naming the door. */
  note(message: string): void {
    this.audit?.logError({ level: "info", message: `${message}, door: ${this.door()}` });
  }

  private mayRead(paths: string[]): Promise<boolean[]> {
    const landsAt = this.resolver();
    return Promise.all(paths.map(async (p) => (await this.judge(p, "GET", landsAt))?.allowed ?? false));
  }

  private resolver(): (path: string) => string | null {
    const onDisk = onDiskAccessFor(this.app.vault.adapter);
    return onDisk ? vaultPathResolver(onDisk) : (path) => path;
  }

  /** The decision for a path and for where it lands through symlinks: both must
   *  allow it. Null when it lands outside the vault. */
  private async judge(path: string, method: HttpMethod, landsAt: (path: string) => string | null): Promise<FilterDecision | null> {
    const landed = landsAt(path);
    if (landed === null) return null;
    const decision = await this.evaluate(path, method);
    return !decision.allowed || landed === path ? decision : this.evaluate(landed, method);
  }

  // Fail closed: a rule that throws denies.
  private async evaluate(path: string, method: HttpMethod): Promise<FilterDecision> {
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
    this.log(op, path, method, reason, 403);
    throw new AccessDeniedError(code, path);
  }

  private log(op: string, path: string, method: HttpMethod, reason: string, statusCode: number): void {
    this.audit?.logError({
      level: "warn",
      message: `access denied by ${reason}, door: ${this.door()}, op: ${op}`,
      method,
      path,
      statusCode,
    });
  }
}
