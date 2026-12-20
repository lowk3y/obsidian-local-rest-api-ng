import { App, Modal, Notice, Setting, SettingDefinitionPage } from "obsidian";
import type express from "express";
import type LocalRestApi from "../main";
import { AuditLogger } from "../audit/audit-logger";
import {
  appendRule,
  generateDefaultRulesFile,
  loadRulesFile,
  removeRuleByLine,
  type RuleEntry,
  toggleRuleByLine,
} from "../filters/rules-file";
import type { FilterMode, HttpMethod } from "../filters/types";
import { redactSignedUrl } from "../requestHandler";

function pluginDir(plugin: LocalRestApi): string {
  return `${plugin.app.vault.configDir}/plugins/${plugin.manifest.id}`;
}

/** Load access-rules.conf (writing the template on first run), start the audit
 *  log, and log every request. Call before setupRouter so the access log runs first. */
export async function initSecurity(plugin: LocalRestApi): Promise<void> {
  // No VaultOperations means no vault access to guard (a test double).
  if (!plugin.requestHandler.operations) return;
  const adapter = plugin.app.vault.adapter;
  const dir = pluginDir(plugin);
  const rulesPath = `${dir}/access-rules.conf`;
  if (!(await adapter.exists(rulesPath))) {
    await adapter.write(rulesPath, generateDefaultRulesFile());
  }
  const guard = plugin.requestHandler.operations.guard;
  const audit = new AuditLogger(adapter, dir);
  guard.audit = audit;
  await guard.engine.reloadRules(adapter, dir);
  if (guard.engine.rulesError) {
    audit.logError({ level: "error", message: `access-rules.conf unusable, denying all access: ${guard.engine.rulesError}` });
  }
  plugin.requestHandler.api.use((req: express.Request, res: express.Response, next: express.NextFunction) => {
    res.on("finish", () => {
      audit.logAccess({
        remoteAddr: req.ip ?? req.socket.remoteAddress ?? "127.0.0.1",
        method: req.method,
        path: redactSignedUrl(req.originalUrl || req.url),
        httpVersion: req.httpVersion,
        statusCode: res.statusCode,
        contentLength: parseInt(res.getHeader("content-length") as string, 10) || 0,
        referer: req.get("referer") ?? "",
        userAgent: req.get("user-agent") ?? "",
      });
    });
    next();
  });
}

/** The "Security filtering" settings page. */
export function securitySettingsPage(plugin: LocalRestApi): SettingDefinitionPage {
  const settings = () => plugin.settings;
  const guard = () => plugin.requestHandler.operations.guard;
  const save = () => plugin.saveSettings();

  return {
    type: "page",
    name: "Security filtering",
    desc: "Which vault files the API may reach, read-only mode, and the audit log.",
    items: [
      {
        name: "Enable security filtering",
        desc: "Filter all vault access by the rules below. Off restores unrestricted access.",
        render: (setting) => {
          setting.addToggle((cb) =>
            cb.setValue(settings().securityFilterEnabled ?? true).onChange(async (value) => {
              settings().securityFilterEnabled = value;
              await save();
            }),
          );
        },
      },
      {
        name: "Default policy",
        desc: "What happens when no rule matches a file. Deny is recommended.",
        render: (setting) => {
          setting.addDropdown((cb) =>
            cb
              .addOption("deny", "Deny (recommended)")
              .addOption("allow", "Allow")
              .setValue(settings().defaultPolicy ?? "deny")
              .onChange(async (value) => {
                settings().defaultPolicy = value as FilterMode;
                await save();
              }),
          );
        },
      },
      {
        name: "Read-only mode",
        desc: "Refuse every write: create, append, patch, delete, move, copy, commands and opening files.",
        render: (setting) => {
          setting.addToggle((cb) =>
            cb.setValue(settings().readOnlyMode ?? false).onChange(async (value) => {
              settings().readOnlyMode = value;
              await save();
            }),
          );
        },
      },
      {
        name: "Allow commands",
        desc: "Let the API run Obsidian commands. Off by default: a command can read or change any note, and the access rules cannot judge what it does. Listing commands is always allowed.",
        render: (setting) => {
          setting.addToggle((cb) =>
            cb.setValue(settings().allowCommands ?? false).onChange(async (value) => {
              settings().allowCommands = value;
              await save();
            }),
          );
        },
      },
      {
        name: "Allow unfiltered extensions",
        desc: "Let other plugins add routes, MCP tools and events. These bypass the access rules. Applies when the plugins next load.",
        render: (setting) => {
          setting.addToggle((cb) =>
            cb.setValue(settings().allowUnfilteredExtensions ?? false).onChange(async (value) => {
              settings().allowUnfilteredExtensions = value;
              await save();
            }),
          );
        },
      },
      {
        name: "Global allow tag",
        desc: "Files with this tag are always accessible, regardless of other rules.",
        render: (setting) => {
          setting.addText((cb) =>
            cb.setValue(settings().globalAllowTag ?? "#ai-allow").onChange(async (value) => {
              settings().globalAllowTag = value;
              await save();
            }),
          );
        },
      },
      {
        name: "Global deny tag",
        desc: "Files with this tag are always denied, overriding all other rules.",
        render: (setting) => {
          setting.addText((cb) =>
            cb.setValue(settings().globalDenyTag ?? "#ai-deny").onChange(async (value) => {
              settings().globalDenyTag = value;
              await save();
            }),
          );
        },
      },
      {
        name: "Access rules",
        desc: "Loaded from access-rules.conf in the plugin directory. Checked by type (folder, name, tag, keyword); within a type the first match wins.",
        render: (setting) => {
          const el = setting.settingEl.createDiv();
          void renderRules(plugin, el);
        },
      },
      {
        name: "Test filter",
        desc: "Enter a vault path to see whether it would be allowed or denied.",
        render: (setting) => {
          let input = "";
          const result = setting.descEl.createDiv();
          setting
            .addText((cb) => cb.setPlaceholder("path/to/note.md").onChange((value) => (input = value)))
            .addButton((cb) =>
              cb.setButtonText("Test").onClick(async () => {
                if (!input) return;
                const decision = await guard().engine.evaluateFile(
                  input,
                  {
                    defaultPolicy: settings().defaultPolicy ?? "deny",
                    globalAllowTag: settings().globalAllowTag ?? "",
                    globalDenyTag: settings().globalDenyTag ?? "",
                  },
                  "GET",
                );
                result.setText(`${decision.allowed ? "ALLOWED" : "DENIED"}: ${decision.reason}`);
              }),
            );
        },
      },
      {
        name: "Logs",
        desc: "Access log (every request) and error log (denials and errors).",
        render: (setting) => {
          setting
            .addButton((cb) => cb.setButtonText("Access log").onClick(() => showLog(plugin.app, guard().audit, "access")))
            .addButton((cb) => cb.setButtonText("Error log").onClick(() => showLog(plugin.app, guard().audit, "error")))
            .addButton((cb) =>
              cb
                .setDestructive()
                .setButtonText("Clear logs")
                .onClick(async () => {
                  try {
                    await guard().audit?.clearLogs();
                    new Notice("Logs cleared");
                  } catch (err) {
                    new Notice(`Could not clear logs: ${err instanceof Error ? err.message : String(err)}`);
                  }
                }),
            );
        },
      },
    ],
  };
}

async function renderRules(plugin: LocalRestApi, el: HTMLElement): Promise<void> {
  const adapter = plugin.app.vault.adapter;
  const dir = pluginDir(plugin);
  const redraw = async () => {
    await plugin.requestHandler.operations.guard.engine.reloadRules(adapter, dir);
    await renderRules(plugin, el);
  };
  el.empty();
  let entries: RuleEntry[] = [];
  try {
    entries = (await loadRulesFile(adapter, dir))?.entries ?? [];
  } catch (err) {
    el.createEl("p", { text: `Rules file unusable, all access denied: ${err instanceof Error ? err.message : String(err)}` });
  }
  if (entries.length === 0) el.createEl("p", { text: "No rules defined yet." });
  for (const { rule, filterType, lineNumber } of entries) {
    const methods = rule.methods?.length ? ` [${rule.methods.join(",")}]` : "";
    new Setting(el)
      .setName(`${rule.enabled ? "" : "[disabled] "}${rule.mode.toUpperCase()} ${filterType}: ${rule.pattern}`)
      .setDesc(`Line ${lineNumber + 1}${methods}${rule.isRegex ? " [regex]" : ""}`)
      .addToggle((cb) =>
        cb.setValue(rule.enabled).onChange(async (value) => {
          await toggleRuleByLine(adapter, dir, lineNumber, value);
          await redraw();
        }),
      )
      .addButton((cb) =>
        cb
          .setDestructive()
          .setButtonText("Delete")
          .onClick(async () => {
            await removeRuleByLine(adapter, dir, lineNumber);
            await redraw();
          }),
      );
  }
  new Setting(el)
    .addButton((cb) => cb.setButtonText("Reload").onClick(redraw))
    .addButton((cb) => cb.setButtonText("Add rule").onClick(() => addRule(plugin.app, adapter, dir, redraw)));
}

function addRule(app: App, adapter: App["vault"]["adapter"], dir: string, done: () => Promise<void>): void {
  const modal = new Modal(app);
  modal.titleEl.setText("Add access rule");
  let mode: FilterMode = "allow";
  let filterType = "folder";
  let pattern = "";
  let isRegex = false;
  let methods = "";
  const el = modal.contentEl;
  new Setting(el).setName("Mode").addDropdown((cb) =>
    cb.addOption("allow", "Allow").addOption("deny", "Deny").setValue(mode).onChange((v) => (mode = v as FilterMode)),
  );
  new Setting(el).setName("Filter type").addDropdown((cb) =>
    cb
      .addOption("folder", "Folder (path glob)")
      .addOption("name", "Document name")
      .addOption("tag", "Tag")
      .addOption("keyword", "Keyword (content)")
      .setValue(filterType)
      .onChange((v) => (filterType = v)),
  );
  new Setting(el)
    .setName("Pattern")
    .setDesc("Glob pattern, tag name, or keyword to match.")
    .addText((cb) => cb.setPlaceholder("Projects/**").onChange((v) => (pattern = v)));
  new Setting(el).setName("Is regex").addToggle((cb) => cb.onChange((v) => (isRegex = v)));
  new Setting(el)
    .setName("Methods")
    .setDesc("Comma-separated HTTP methods to limit the rule to. Empty applies to all.")
    .addText((cb) => cb.onChange((v) => (methods = v)));
  new Setting(el).addButton((cb) =>
    cb
      .setCta()
      .setButtonText("Add rule")
      .onClick(async () => {
        if (!pattern) return;
        const list = methods
          .split(",")
          .map((m) => m.trim().toUpperCase())
          .filter((m): m is HttpMethod => ["GET", "PUT", "POST", "PATCH", "DELETE"].includes(m));
        await appendRule(adapter, dir, filterType, {
          id: crypto.randomUUID(),
          mode,
          pattern,
          isRegex,
          enabled: true,
          description: "",
          methods: list.length > 0 ? list : undefined,
        });
        modal.close();
        await done();
      }),
  );
  modal.open();
}

function showLog(app: App, audit: AuditLogger | null, logType: "access" | "error"): void {
  if (!audit) return;
  const modal = new Modal(app);
  modal.titleEl.setText(`${logType === "access" ? "Access" : "Error"} log (recent 100)`);
  const pre = modal.contentEl.createEl("pre");
  void audit.readRecentLines(logType, 100).then((lines) => {
    pre.setText(lines.length > 0 ? lines.join("\n") : "No log entries found.");
  });
  modal.open();
}
