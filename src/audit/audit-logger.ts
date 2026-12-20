import type { DataAdapter } from "obsidian";

/** Most log writes waiting at once; past it, access lines go first. */
export const MaxPendingLogWrites = 1000;

/** Largest a log file grows before it is rotated to `<name>.1`. */
export const MaxLogFileBytes = 5 * 1024 * 1024;

type LogJob = { kind: "access" | "error" | "control"; run: () => Promise<void>; skip: () => void };

/**
 * Format a Date as a CLF (Common Log Format) timestamp:
 * [10/Oct/2000:13:55:36 -0700]
 */
function formatCLFDate(date: Date): string {
  const months = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
  ];
  const day = date.getDate().toString().padStart(2, "0");
  const month = months[date.getMonth()];
  const year = date.getFullYear();
  const hours = date.getHours().toString().padStart(2, "0");
  const minutes = date.getMinutes().toString().padStart(2, "0");
  const seconds = date.getSeconds().toString().padStart(2, "0");
  const tzOffset = -date.getTimezoneOffset();
  const tzSign = tzOffset >= 0 ? "+" : "-";
  const tzHours = Math.floor(Math.abs(tzOffset) / 60)
    .toString()
    .padStart(2, "0");
  const tzMins = (Math.abs(tzOffset) % 60).toString().padStart(2, "0");
  return `[${day}/${month}/${year}:${hours}:${minutes}:${seconds} ${tzSign}${tzHours}${tzMins}]`;
}

export class AuditLogger {
  private accessLogPath: string | null = null;
  private errorLogPath: string | null = null;
  private adapter: DataAdapter | null = null;

  constructor(adapter: DataAdapter, pluginDir: string, private readonly maxLogBytes = MaxLogFileBytes) {
    this.adapter = adapter;
    this.accessLogPath = `${pluginDir}/logs/access.log`;
    this.errorLogPath = `${pluginDir}/logs/error.log`;
    this.ensureLogsDir(pluginDir);
  }

  /** Writes waiting their turn. One runs at a time, in order, so two lines
   *  never race to create a file and Clear never races a write. */
  private pending: LogJob[] = [];
  private draining = false;
  private droppedAccess = 0;
  private droppedErrors = 0;

  /** Queue a job; resolves once it has run. Over the cap an access line is
   *  dropped (the newest, or the oldest queued one to make room for anything
   *  else); an error line is dropped only when no access line is left to drop.
   *  Every drop is counted and reported once the queue drains. */
  private enqueue(kind: LogJob["kind"], work: () => Promise<void>): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const job: LogJob = {
        kind,
        run: async () => {
          try {
            await work();
            resolve();
          } catch (err) {
            // A failed clear must reach the caller; a failed log line is not worth a crash.
            if (kind === "control") reject(err instanceof Error ? err : new Error(String(err)));
            else resolve();
          }
        },
        skip: resolve,
      };
      if (kind !== "control" && this.pending.length >= MaxPendingLogWrites) {
        const oldestAccess = this.pending.findIndex((queued) => queued.kind === "access");
        if (kind === "access" || oldestAccess === -1) {
          if (kind === "access") this.droppedAccess++;
          else this.droppedErrors++;
          resolve();
          return;
        }
        this.pending.splice(oldestAccess, 1)[0].skip();
        this.droppedAccess++;
      }
      this.pending.push(job);
      void this.drain();
    });
  }

  private async drain(): Promise<void> {
    if (this.draining) return;
    this.draining = true;
    try {
      let job: LogJob | undefined;
      while ((job = this.pending.shift())) {
        try {
          await job.run();
        } catch (err) {
          console.error("[REST API] Failed to write log:", err);
        }
        if (this.pending.length === 0 && this.droppedAccess + this.droppedErrors > 0) {
          const message = `audit queue full: dropped ${this.droppedAccess} access and ${this.droppedErrors} error line(s)`;
          this.droppedAccess = 0;
          this.droppedErrors = 0;
          this.logError({ level: "error", message });
        }
      }
    } finally {
      this.draining = false;
    }
  }

  /**
   * Create logs/ under the plugin directory if it is missing.
   */
  private ensureLogsDir(pluginDir: string): void {
    const logsDir = `${pluginDir}/logs`;
    void this.enqueue("control", async () => {
      if (!(await this.adapter.exists(logsDir))) await this.adapter.mkdir(logsDir);
    });
  }

  private async writeLine(logPath: string, line: string): Promise<void> {
    const adapter = this.adapter;
    const size = (await adapter.stat(logPath))?.size;
    if (size !== undefined && size + Buffer.byteLength(line) <= this.maxLogBytes) {
      await adapter.append(logPath, line);
      return;
    }
    if (size !== undefined) {
      if (await adapter.exists(`${logPath}.1`)) await adapter.remove(`${logPath}.1`);
      await adapter.rename(logPath, `${logPath}.1`);
    }
    await adapter.write(logPath, line);
  }

  /**
   * Append a line to a log file using Obsidian's vault adapter.
   * Does not wait for the write, so a request is never held up by logging.
   */
  private appendToLog(logPath: string, line: string, kind: "access" | "error"): void {
    if (!this.adapter) return;
    void this.enqueue(kind, () => this.writeLine(logPath, line));
  }

  /**
   * Write an access log line in Combined Log Format (nginx/apache style).
   * Every request is logged, allowed or not.
   *
   * Format:
   * remote_addr - - [time] "method path HTTP/ver" status bytes "referer" "user-agent"
   */
  logAccess(entry: {
    remoteAddr: string;
    method: string;
    path: string;
    httpVersion: string;
    statusCode: number;
    contentLength: number;
    referer: string;
    userAgent: string;
  }): void {
    if (!this.accessLogPath) return;

    const now = new Date();
    const clf = formatCLFDate(now);
    const referer = entry.referer || "-";
    const ua = entry.userAgent || "-";
    const contentLength = entry.contentLength > 0 ? entry.contentLength.toString() : "-";

    const line = `${entry.remoteAddr} - - ${clf} "${entry.method} ${entry.path} HTTP/${entry.httpVersion}" ${entry.statusCode} ${contentLength} "${referer}" "${ua}"\n`;

    this.appendToLog(this.accessLogPath, line, "access");
  }

  /**
   * Write an error log line in nginx error log format.
   * Logs denied requests, filter errors, middleware errors, and server errors.
   *
   * Format:
   * YYYY/MM/DD HH:MM:SS [level] message, client: IP, method: METHOD, path: PATH
   */
  logError(entry: {
    level: "error" | "warn" | "info";
    message: string;
    clientIp?: string;
    method?: string;
    path?: string;
    statusCode?: number;
  }): void {
    if (!this.errorLogPath) return;

    const now = new Date();
    const date = [
      now.getFullYear(),
      (now.getMonth() + 1).toString().padStart(2, "0"),
      now.getDate().toString().padStart(2, "0"),
    ].join("/");
    const time = [
      now.getHours().toString().padStart(2, "0"),
      now.getMinutes().toString().padStart(2, "0"),
      now.getSeconds().toString().padStart(2, "0"),
    ].join(":");

    const parts = [`${date} ${time} [${entry.level}] ${entry.message}`];
    if (entry.clientIp) parts.push(`client: ${entry.clientIp}`);
    if (entry.method) parts.push(`method: ${entry.method}`);
    if (entry.path) parts.push(`path: ${entry.path}`);
    if (entry.statusCode) parts.push(`status: ${entry.statusCode}`);

    const line = parts.join(", ") + "\n";

    this.appendToLog(this.errorLogPath, line, "error");
  }

  /**
   * Read the most recent lines from a log file.
   */
  async readRecentLines(logType: "access" | "error", count = 100): Promise<string[]> {
    const path = logType === "access" ? this.accessLogPath : this.errorLogPath;
    if (!path || !this.adapter) return [];
    const exists = await this.adapter.exists(path);
    if (!exists) return [];
    const content = await this.adapter.read(path);
    const lines = content.split("\n").filter(l => l.trim());
    return lines.slice(-count);
  }

  /**
   * Clear both log files and their rotated copies.
   */
  async clearLogs(): Promise<void> {
    await this.enqueue("control", () => this.clearNow());
  }

  private async clearNow(): Promise<void> {
    for (const logPath of [this.accessLogPath, this.errorLogPath]) {
      if (!logPath || !this.adapter) continue;
      if (await this.adapter.exists(logPath)) await this.adapter.write(logPath, "");
      if (await this.adapter.exists(`${logPath}.1`)) await this.adapter.remove(`${logPath}.1`);
    }
  }
}
