import fs from "fs";
import os from "os";
import path from "path";
import http from "http";
import request from "supertest";
import { McpServer } from "@modelcontextprotocol/server";

import RequestHandler from "../requestHandler";
import { McpHandler } from "../mcpHandler";
import { VaultOperations } from "../vaultOperations";
import { AuditLogger, MaxLogFileBytes } from "../audit/audit-logger";
import { parseRulesFile } from "../filters/rules-file";
import { LocalRestApiSettings } from "../types";
import { SECURITY_FILTER_DEFAULTS } from "./vaultGuard";
import {
  App,
  CachedMetadata,
  FileSystemAdapter,
  Command,
  PluginManifest,
  SearchResult,
  TFile,
  _prepareSimpleSearchMock,
} from "../../mocks/obsidian";

const API_KEY = "key";
const ACCESS_DENIED = 40300;
const WRITE_DENIED = 40301;

function file(path: string): TFile {
  const f = new TFile();
  f.path = path;
  f.basename = (path.split("/").pop() ?? path).replace(/\.md$/, "");
  return f;
}

function securitySettings(overrides: Partial<LocalRestApiSettings> = {}): LocalRestApiSettings {
  return {
    apiKey: API_KEY,
    crypto: { cert: "cert", privateKey: "privateKey", publicKey: "publicKey" },
    port: 1,
    insecurePort: 2,
    enableInsecureServer: false,
    securityFilterEnabled: true,
    defaultPolicy: "allow",
    readOnlyMode: false,
    globalAllowTag: "#ai-allow",
    globalDenyTag: "#ai-deny",
    ...overrides,
  };
}

/** An AuditLogger over an in-memory adapter, so the written line can be read back. */
function memoryAudit(): { logger: AuditLogger; lines: () => Promise<string> } {
  let written = "";
  const adapter = {
    exists: async () => written !== "",
    stat: async () => (written !== "" ? { size: written.length } : null),
    mkdir: async () => undefined,
    // A real write replaces the file, so a lost race shows up as a lost line.
    write: async (_path: string, data: string) => {
      await new Promise((resolve) => setTimeout(resolve, 0));
      written = data;
    },
    append: async (_path: string, data: string) => {
      written += data;
    },
  };
  // @ts-ignore: a minimal stand-in for DataAdapter
  const logger = new AuditLogger(adapter, "plugin");
  const lines = async () => {
    await new Promise((resolve) => setTimeout(resolve, 20));
    return written;
  };
  return { logger, lines };
}

/** Nothing in the mock vault changed. */
function expectUntouched(app: App): void {
  expect(app.vault._modify).toBeUndefined();
  expect(app.vault._create).toBeUndefined();
  expect(app.vault.adapter._write).toBeUndefined();
  expect(app.vault.adapter._writeBinary).toBeUndefined();
  expect(app.vault.adapter._remove).toBeUndefined();
  expect(app.fileManager._trashFile).toBeUndefined();
  expect(app._executeCommandById).toBeUndefined();
}

function setup(settings: LocalRestApiSettings, rules = "deny folder Private/**\n") {
  const app = new App();
  // @ts-ignore: the mock App does not match the full interface
  const handler = new RequestHandler(app, new PluginManifest(), settings);
  handler.setupRouter();
  handler.operations.guard.engine.fileRules = parseRulesFile(rules).grouped;
  const audit = memoryAudit();
  handler.operations.guard.audit = audit.logger;
  const server = http.createServer(handler.api);
  return { app, handler, server, audit };
}

describe("security layer over REST", () => {
  let ctx: ReturnType<typeof setup>;
  const auth = `Bearer ${API_KEY}`;

  afterEach(() => {
    ctx.server.close();
    ctx.handler.dispose();
    _prepareSimpleSearchMock.behavior = null;
  });

  test("read-only all verbs are refused and the vault is untouched", async () => {
    ctx = setup(securitySettings({ readOnlyMode: true }), "");
    const { app, server } = ctx;
    const command = new Command();
    command.id = "cmd";
    app.commands.commands[command.id] = command;

    const attempts = [
      () => request(server).put("/vault/a.md").set("Content-Type", "text/markdown").send("x"),
      () => request(server).post("/vault/a.md").set("Content-Type", "text/markdown").send("x"),
      () => request(server)
        .patch("/vault/a.md")
        .set("Content-Type", "application/json")
        .send({ targetType: "heading", target: ["Intro"], operation: "append", content: "x" }),
      () => request(server)
        .patch("/vault/a.md")
        .set("Markdown-Patch-Version", "1")
        .set("Content-Type", "text/markdown")
        .set("Operation", "append")
        .set("Target-Type", "heading")
        .set("Target", "Intro")
        .send("x"),
      () => request(server).delete("/vault/a.md"),
      () => request(server).move("/vault/a.md").set("Destination", "b.md"),
      () => request(server).copy("/vault/a.md").set("Destination", "b.md"),
      () => request(server).put("/active/").set("Content-Type", "text/markdown").send("x"),
      () => request(server).post("/active/").set("Content-Type", "text/markdown").send("x"),
      () => request(server).delete("/active/"),
      () => request(server).post("/commands/cmd/"),
      () => request(server).post("/open/a.md"),
    ];
    for (const attempt of attempts) {
      const res = await attempt().set("Authorization", auth);
      expect([res.req.method, res.req.path, res.status, res.body.errorCode]).toEqual([
        res.req.method,
        res.req.path,
        403,
        WRITE_DENIED,
      ]);
    }
    expectUntouched(app);

    // Reads still work.
    await request(server).get("/vault/a.md").set("Authorization", auth).expect(200);
  });

  test("denied note read returns 403 with AccessDenied", async () => {
    ctx = setup(securitySettings());
    const res = await request(ctx.server).get("/vault/Private/s.md").set("Authorization", auth);
    expect(res.status).toBe(403);
    expect(res.body.errorCode).toBe(ACCESS_DENIED);
    await request(ctx.server).get("/vault/Public/a.md").set("Authorization", auth).expect(200);
  });

  test("directory listing drops denied entries", async () => {
    ctx = setup(securitySettings(), "deny name secret.md\n");
    ctx.app.vault._files = [file("notes/ok.md"), file("notes/secret.md")];
    ctx.app.vault.adapter._exists = false;
    const res = await request(ctx.server).get("/vault/notes/").set("Authorization", auth).expect(200);
    expect(res.body.files).toEqual(["ok.md"]);
  });

  test("search filtered: simple and JsonLogic search never return a denied note", async () => {
    ctx = setup(securitySettings());
    ctx.app.vault._markdownFiles = [file("Public/a.md"), file("Private/s.md")];
    ctx.app.vault._cachedRead = "needle";
    _prepareSimpleSearchMock.behavior = () => () => {
      const r = new SearchResult();
      r.score = 1;
      r.matches = [[0, 1]];
      return r;
    };

    const simple = await request(ctx.server)
      .post("/search/simple/?query=needle")
      .set("Authorization", auth)
      .expect(200);
    expect(simple.body.map((r: { filename: string }) => r.filename)).toEqual(["Public/a.md"]);

    const logic = await request(ctx.server)
      .post("/search/")
      .set("Authorization", auth)
      .set("Content-Type", "application/vnd.olrapi.jsonlogic+json")
      .send({ glob: ["*", { var: "path" }] })
      .expect(200);
    expect(logic.body.map((r: { filename: string }) => r.filename)).toEqual(["Public/a.md"]);
  });

  test("tags filtered: a denied note's tags are not counted", async () => {
    ctx = setup(securitySettings());
    ctx.app.vault._markdownFiles = [file("Public/a.md"), file("Private/s.md")];
    const caches: Record<string, CachedMetadata> = {
      "Public/a.md": Object.assign(new CachedMetadata(), { tags: [{ tag: "#shared" }] }),
      "Private/s.md": Object.assign(new CachedMetadata(), {
        tags: [{ tag: "#shared" }, { tag: "#secret" }],
      }),
    };
    ctx.app.metadataCache.getFileCache = (f: TFile) => caches[f.path] ?? new CachedMetadata();
    const res = await request(ctx.server).get("/tags/").set("Authorization", auth).expect(200);
    expect(res.body.tags).toEqual([{ name: "shared", count: 1 }]);
  });

  test("move copy both ends are judged", async () => {
    ctx = setup(securitySettings());
    const { app, server } = ctx;
    const cases: Array<[string, string]> = [
      ["Private/s.md", "Public/x.md"],
      ["Public/a.md", "Private/x.md"],
    ];
    for (const [from, to] of cases) {
      for (const verb of ["move", "copy"] as const) {
        const res = await request(server)[verb](`/vault/${from}`)
          .set("Authorization", auth)
          .set("Destination", to);
        expect([verb, from, to, res.status, res.body.errorCode]).toEqual([
          verb,
          from,
          to,
          403,
          ACCESS_DENIED,
        ]);
      }
    }
    expectUntouched(app);

    // Allowed on both ends: not refused by the layer.
    const ok = await request(server)
      .copy("/vault/Public/a.md")
      .set("Authorization", auth)
      .set("Destination", "Public/b.md");
    expect(ok.status).not.toBe(403);
  });

  test("audit denial fields: a REST denial logs door, method and path", async () => {
    ctx = setup(securitySettings());
    await request(ctx.server).get("/vault/Private/s.md").set("Authorization", auth).expect(403);
    const log = await ctx.audit.lines();
    expect(log).toContain("door: rest");
    expect(log).toContain("method: GET");
    expect(log).toContain("path: Private/s.md");
  });
});

describe("security layer over MCP", () => {
  let registerTool: jest.SpyInstance;
  let app: App;
  let ops: VaultOperations;
  let audit: ReturnType<typeof memoryAudit>;

  function build(settings: LocalRestApiSettings, rules = "deny folder Private/**\n"): void {
    app = new App();
    // @ts-ignore: the mock App does not match the full interface
    ops = new VaultOperations(app, settings);
    ops.guard.engine.fileRules = parseRulesFile(rules).grouped;
    audit = memoryAudit();
    ops.guard.audit = audit.logger;
    registerTool = jest.spyOn(McpServer.prototype, "registerTool");
    // @ts-ignore: buildServer is private
    new McpHandler(ops, settings).buildServer();
  }

  function tool(name: string): (args: Record<string, unknown>) => Promise<unknown> {
    const call = registerTool.mock.calls.find((c: unknown[]) => c[0] === name);
    if (!call) throw new Error(`Tool "${name}" was not registered`);
    return call[2];
  }

  afterEach(() => {
    ops.dispose();
    jest.restoreAllMocks();
  });

  test("mcp read filtered: every read tool refuses a denied note", async () => {
    build(securitySettings());
    app.vault._getAbstractFileByPath = file("Private/s.md");
    const reads: Array<[string, Record<string, unknown>]> = [
      ["vault_read", { path: "Private/s.md" }],
      ["vault_read", { path: "Private/s.md", targetType: "heading", target: ["Intro"] }],
      ["vault_read_binary", { path: "Private/s.md" }],
      ["vault_get_document_map", { path: "Private/s.md" }],
    ];
    for (const [name, args] of reads) {
      await expect(tool(name)(args)).rejects.toThrow(/Access denied/);
    }

    app.vault._files = [file("Private/s.md"), file("Public/a.md")];
    const listed = (await tool("vault_list")({})) as { content: { text: string }[] };
    expect(listed.content[0].text).not.toContain("Private");

    app.vault._markdownFiles = [file("Private/s.md"), file("Public/a.md")];
    app.vault._cachedRead = "needle";
    _prepareSimpleSearchMock.behavior = () => () => {
      const r = new SearchResult();
      r.score = 1;
      r.matches = [[0, 1]];
      return r;
    };
    const simple = (await tool("search_simple")({ query: "needle" })) as { content: { text: string }[] };
    expect(simple.content[0].text).not.toContain("Private");
    const logic = (await tool("search_query")({ query: { glob: ["*", { var: "path" }] } })) as {
      content: { text: string }[];
    };
    expect(logic.content[0].text).not.toContain("Private");
    _prepareSimpleSearchMock.behavior = null;
  });

  test("mcp read-only: every write tool is refused and the vault is untouched", async () => {
    build(securitySettings({ readOnlyMode: true }), "");
    const command = new Command();
    command.id = "cmd";
    app.commands.commands[command.id] = command;
    const writes: Array<[string, Record<string, unknown>]> = [
      ["vault_write", { path: "a.md", content: "x" }],
      ["vault_append", { path: "a.md", content: "x" }],
      ["vault_patch", { path: "a.md", targetType: "heading", target: ["Intro"], operation: "append", content: "x" }],
      ["vault_delete", { path: "a.md" }],
      ["vault_move", { path: "a.md", destination: "b.md" }],
      ["vault_copy", { path: "a.md", destination: "b.md" }],
      ["command_execute", { commandId: "cmd" }],
      ["open_file", { path: "a.md" }],
    ];
    for (const [name, args] of writes) {
      await expect(tool(name)(args)).rejects.toThrow(/Access denied/);
    }
    expectUntouched(app);
  });

  test("audit denial fields: an MCP denial logs door, method and path", async () => {
    build(securitySettings());
    app.vault._getAbstractFileByPath = file("Private/s.md");
    await expect(tool("vault_read")({ path: "Private/s.md" })).rejects.toThrow(/Access denied/);
    const log = await audit.lines();
    expect(log).toContain("door: mcp");
    expect(log).toContain("method: GET");
    expect(log).toContain("path: Private/s.md");
  });
});

describe("filter rules, read-only mode and audit", () => {
  const auth = `Bearer ${API_KEY}`;
  let ctx: ReturnType<typeof setup>;
  let registerTool: jest.SpyInstance;

  function mcpTool(handler: RequestHandler, name: string): (args: Record<string, unknown>) => Promise<unknown> {
    registerTool = jest.spyOn(McpServer.prototype, "registerTool");
    // @ts-ignore: buildServer is private
    handler.mcpHandler.buildServer();
    const call = registerTool.mock.calls.find((c: unknown[]) => c[0] === name);
    if (!call) throw new Error(`Tool "${name}" was not registered`);
    return call[2];
  }

  afterEach(() => {
    ctx.server.close();
    ctx.handler.dispose();
    jest.restoreAllMocks();
    _prepareSimpleSearchMock.behavior = null;
  });

  test("read-only independent: writes refused with filtering off, over REST and MCP", async () => {
    ctx = setup(securitySettings({ securityFilterEnabled: false, readOnlyMode: true }), "");
    const res = await request(ctx.server)
      .put("/vault/a.md")
      .set("Authorization", auth)
      .set("Content-Type", "text/markdown")
      .send("x");
    expect([res.status, res.body.errorCode]).toEqual([403, WRITE_DENIED]);
    await expect(mcpTool(ctx.handler, "vault_write")({ path: "a.md", content: "x" })).rejects.toThrow(/Access denied/);
    expectUntouched(ctx.app);
  });

  test("read-only independent: a missing securityFilterEnabled means on", async () => {
    const settings = securitySettings();
    delete settings.securityFilterEnabled;
    ctx = setup(settings);
    await request(ctx.server).get("/vault/Private/s.md").set("Authorization", auth).expect(403);
  });

  test("method-scoped rules: a GET-only rule does not shadow a later PUT rule", async () => {
    ctx = setup(securitySettings(), "allow folder Private/** GET\ndeny folder Private/secret.md PUT\n");
    await request(ctx.server).get("/vault/Private/secret.md").set("Authorization", auth).expect(200);
    const put = await request(ctx.server)
      .put("/vault/Private/secret.md")
      .set("Authorization", auth)
      .set("Content-Type", "text/markdown")
      .send("x");
    expect([put.status, put.body.errorCode]).toEqual([403, ACCESS_DENIED]);
    for (const verb of ["move", "copy"] as const) {
      const res = await request(ctx.server)[verb]("/vault/Public/a.md")
        .set("Authorization", auth)
        .set("Destination", "Private/secret.md");
      expect([verb, res.status]).toEqual([verb, 403]);
    }
    expectUntouched(ctx.app);
  });

  test("method-scoped rules: MOVE and COPY sources are judged under their own methods", async () => {
    ctx = setup(securitySettings(), "allow folder Private/** PUT,DELETE\ndeny folder Private/secret.md GET\n");
    for (const verb of ["move", "copy"] as const) {
      const res = await request(ctx.server)[verb]("/vault/Private/secret.md")
        .set("Authorization", auth)
        .set("Destination", "Public/x.md");
      expect([verb, res.status]).toEqual([verb, 403]);
    }
    expectUntouched(ctx.app);
  });

  test("rules load fails closed: an unreadable or unparsable rules file denies everything until a good reload", async () => {
    ctx = setup(securitySettings(), "");
    const engine = ctx.handler.operations.guard.engine;
    let content: string | null = null;
    const adapter = {
      exists: async () => true,
      read: async () => {
        if (content === null) throw new Error("EACCES");
        return content;
      },
    };
    const reload = () =>
      // @ts-ignore: a minimal stand-in for DataAdapter
      engine.reloadRules(adapter, "plugin");

    await reload();
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(403);
    const put = await request(ctx.server)
      .put("/vault/a.md")
      .set("Authorization", auth)
      .set("Content-Type", "text/markdown")
      .send("x");
    expect(put.status).toBe(403);
    expect(await ctx.audit.lines()).toContain("EACCES");

    content = "allow folder ok/**\nthis line is not a rule\n";
    await reload();
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(403);

    content = "deny folder Private/**\n";
    await reload();
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(200);
    expectUntouched(ctx.app);
  });

  test("listing hides denied-only folders over REST and MCP", async () => {
    ctx = setup(securitySettings(), "deny name secret*.md\n");
    ctx.app.vault._files = [file("mixed/ok.md"), file("mixed/secret1.md"), file("hidden/secret2.md"), file("top.md")];
    ctx.app.vault.adapter._exists = false;
    const res = await request(ctx.server).get("/vault/").set("Authorization", auth).expect(200);
    expect(res.body.files).toEqual(["mixed/", "top.md"]);
    const listed = (await mcpTool(ctx.handler, "vault_list")({})) as { content: { text: string }[] };
    expect(JSON.parse(listed.content[0].text).files ?? JSON.parse(listed.content[0].text)).toEqual(["mixed/", "top.md"]);
  });

  test("audit every denial: dropped search results are logged, and concurrent denials keep every line", async () => {
    ctx = setup(securitySettings());
    ctx.app.vault._markdownFiles = [file("Public/a.md"), file("Private/s.md")];
    ctx.app.vault._cachedRead = "needle";
    _prepareSimpleSearchMock.behavior = () => () => {
      const r = new SearchResult();
      r.score = 1;
      r.matches = [[0, 1]];
      return r;
    };
    await request(ctx.server).post("/search/simple/?query=needle").set("Authorization", auth).expect(200);
    const afterSearch = await ctx.audit.lines();
    expect(afterSearch).toContain("door: rest");
    expect(afterSearch).toContain("search");
    expect(afterSearch).toContain("Private/s.md");

    const ops = ctx.handler.operations;
    // A fresh log, so both lines race to create the file.
    const fresh = memoryAudit();
    ops.guard.audit = fresh.logger;
    await Promise.all([
      expect(ops.readFileContent("Private/one.md")).rejects.toThrow(),
      expect(ops.readFileContent("Private/two.md")).rejects.toThrow(),
    ]);
    const log = await fresh.lines();
    expect(log).toContain("path: Private/one.md");
    expect(log).toContain("path: Private/two.md");
  });

  test("scalar frontmatter tag: string and list tags both trigger the global tags", async () => {
    ctx = setup(securitySettings(), "");
    const cases: Array<[unknown, number]> = [
      ["ai-deny", 403],
      ["a, ai-deny", 403],
      ["a ai-deny", 403],
      [["a", "ai-deny"], 403],
      ["a", 200],
    ];
    for (const [tags, status] of cases) {
      ctx.app.metadataCache._getFileCache = Object.assign(new CachedMetadata(), { frontmatter: { tags } });
      const res = await request(ctx.server).get("/vault/note.md").set("Authorization", auth);
      expect([tags, res.status]).toEqual([tags, status]);
    }
    ctx.handler.operations.guard.engine.fileRules = parseRulesFile("deny tag #secret\n").grouped;
    ctx.app.metadataCache._getFileCache = Object.assign(new CachedMetadata(), { frontmatter: { tags: "x, secret" } });
    await request(ctx.server).get("/vault/note.md").set("Authorization", auth).expect(403);
  });
});

describe("overwrites and rules file edge cases", () => {
  const auth = `Bearer ${API_KEY}`;
  let ctx: ReturnType<typeof setup>;

  afterEach(() => {
    ctx?.server.close();
    ctx?.handler.dispose();
  });

  test("overwrite judged as delete: MOVE and COPY over an existing destination need DELETE there", async () => {
    ctx = setup(
      securitySettings({ defaultPolicy: "deny" }),
      "allow folder Public/src.md GET,DELETE\nallow folder Private/secret.md PUT\ndeny folder Private/secret.md DELETE\n",
    );
    for (const verb of ["move", "copy"] as const) {
      const res = await request(ctx.server)[verb]("/vault/Public/src.md")
        .set("Authorization", auth)
        .set("Destination", "Private/secret.md")
        .set("Allow-Overwrite", "true");
      expect([verb, res.status, res.body.errorCode]).toEqual([verb, 403, ACCESS_DENIED]);
      // Without overwrite, unchanged: the existing destination is a conflict.
      const plain = await request(ctx.server)[verb]("/vault/Public/src.md")
        .set("Authorization", auth)
        .set("Destination", "Private/secret.md");
      expect([verb, plain.status]).toEqual([verb, 409]);
    }
    expectUntouched(ctx.app);
  });

  test("error survives missing file: a reload that finds no rules file keeps denying", async () => {
    ctx = setup(securitySettings(), "");
    let content: string | null | undefined = undefined; // undefined: unreadable, null: missing
    const adapter = {
      exists: async () => content !== null,
      read: async () => {
        if (content === undefined) throw new Error("EACCES");
        return content;
      },
    };
    // @ts-ignore: a minimal stand-in for DataAdapter
    const reload = () => ctx.handler.operations.guard.engine.reloadRules(adapter, "plugin");
    await reload();
    content = null;
    await reload();
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(403);
    content = "deny folder Private/**\n";
    await reload();
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(200);
  });

  test("error survives missing file: a first load with no file and no prior error is no rules", async () => {
    ctx = setup(securitySettings(), "");
    const adapter = { exists: async () => false, read: async () => "" };
    // @ts-ignore: a minimal stand-in for DataAdapter
    await ctx.handler.operations.guard.engine.reloadRules(adapter, "plugin");
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(200);
  });

  test("trailing method tokens: extra tokens after the methods make the line invalid", async () => {
    expect(parseRulesFile("allow folder Private/** GET GTE\n").invalid).toEqual([1]);
    expect(parseRulesFile('allow folder "Inbox Folder/**" GET\n').entries[0].rule.pattern).toBe("Inbox Folder/**");
    ctx = setup(securitySettings(), "");
    const adapter = { exists: async () => true, read: async () => "allow folder Private/** GET GTE\n" };
    // @ts-ignore: a minimal stand-in for DataAdapter
    await ctx.handler.operations.guard.engine.reloadRules(adapter, "plugin");
    await request(ctx.server).get("/vault/a.md").set("Authorization", auth).expect(403);
  });
});

/** An adapter whose writes wait on a gate the test opens; files kept per path. */
function gatedAdapter() {
  const files: Record<string, string> = {};
  let open!: () => void;
  const gate = new Promise<void>((resolve) => (open = resolve));
  let gated = true;
  const adapter = {
    exists: async (p: string) => p in files,
    stat: async (p: string) => (p in files ? { size: files[p].length } : null),
    mkdir: async () => undefined,
    write: async (p: string, data: string) => {
      if (gated) await gate;
      files[p] = data;
    },
    append: async (p: string, data: string) => {
      if (gated) await gate;
      files[p] += data;
    },
    read: async (p: string) => files[p] ?? "",
  };
  return {
    adapter,
    files,
    release: async () => {
      gated = false;
      open();
      await new Promise((resolve) => setTimeout(resolve, 50));
    },
  };
}

describe("audit logger queue", () => {
  const access = (n: number) => ({
    remoteAddr: "127.0.0.1",
    method: "GET",
    path: `/access/${n}`,
    httpVersion: "1.1",
    statusCode: 200,
    contentLength: 0,
    referer: "",
    userAgent: "",
  });

  test("audit queue bounded: a stuck adapter cannot grow the queue, and denials are never dropped silently", async () => {
    const neverAdapter = {
      exists: async () => false,
      stat: async () => null,
      mkdir: async () => undefined,
      write: () => new Promise<void>(() => undefined),
      append: () => new Promise<void>(() => undefined),
    };
    // @ts-ignore: a minimal stand-in for DataAdapter
    const stuck = new AuditLogger(neverAdapter, "plugin");
    for (let i = 0; i < 5000; i++) stuck.logAccess(access(i));
    for (let i = 0; i < 10; i++) stuck.logError({ level: "warn", message: `denied ${i}` });
    await new Promise((resolve) => setTimeout(resolve, 0));
    // @ts-ignore: private
    const pending = stuck.pending as unknown[];
    expect(pending.length).toBeLessThanOrEqual(1000);

    const { adapter, files, release } = gatedAdapter();
    // @ts-ignore: a minimal stand-in for DataAdapter
    const logger = new AuditLogger(adapter, "plugin");
    for (let i = 0; i < 1500; i++) logger.logAccess(access(i));
    logger.logError({ level: "warn", message: "the denial" });
    await release();
    const errors = files["plugin/logs/error.log"];
    expect(errors).toContain("the denial");
    expect(errors).toMatch(/dropped/);
  });

  test("clear logs failure is reported: a failed clear rejects", async () => {
    const files: Record<string, string> = { "plugin/logs/error.log": "old" };
    const adapter = {
      exists: async (p: string) => p in files,
      mkdir: async () => undefined,
      write: async () => {
        throw new Error("disk full");
      },
      append: async () => undefined,
      read: async (p: string) => files[p] ?? "",
    };
    // @ts-ignore: a minimal stand-in for DataAdapter
    const logger = new AuditLogger(adapter, "plugin");
    await expect(logger.clearLogs()).rejects.toThrow("disk full");
  });

  test("clear logs queued: entries before Clear are cleared, entries after it survive", async () => {
    const { adapter, files, release } = gatedAdapter();
    // @ts-ignore: a minimal stand-in for DataAdapter
    const logger = new AuditLogger(adapter, "plugin");
    logger.logError({ level: "warn", message: "before clear" });
    const cleared = logger.clearLogs();
    logger.logError({ level: "warn", message: "after clear" });
    await release();
    await cleared;
    expect(files["plugin/logs/error.log"]).not.toContain("before clear");
    expect(files["plugin/logs/error.log"]).toContain("after clear");
  });

  test("access log bounded: each log rotates to .1 at its cap", async () => {
    expect(MaxLogFileBytes).toBe(5 * 1024 * 1024);
    const files: Record<string, string> = {};
    const adapter = {
      exists: async (p: string) => p in files,
      mkdir: async () => undefined,
      write: async (p: string, data: string) => {
        files[p] = data;
      },
      append: async (p: string, data: string) => {
        files[p] += data;
      },
      stat: async (p: string) => (p in files ? { type: "file", size: Buffer.byteLength(files[p]) } : null),
      rename: async (from: string, to: string) => {
        if (to in files) throw new Error("destination exists");
        files[to] = files[from];
        delete files[from];
      },
      remove: async (p: string) => {
        delete files[p];
      },
      read: async (p: string) => files[p] ?? "",
    };
    // @ts-ignore: a minimal stand-in for DataAdapter
    const logger = new AuditLogger(adapter, "plugin", 300);
    for (let i = 0; i < 50; i++) logger.logAccess(access(i));
    for (let i = 0; i < 20; i++) logger.logError({ level: "warn", message: `denied ${i}` });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(Object.keys(files).sort()).toEqual([
      "plugin/logs/access.log",
      "plugin/logs/access.log.1",
      "plugin/logs/error.log",
      "plugin/logs/error.log.1",
    ]);
    for (const content of Object.values(files)) expect(Buffer.byteLength(content)).toBeLessThanOrEqual(300);
    expect(files["plugin/logs/access.log"]).toContain("/access/49 ");
    expect(files["plugin/logs/error.log"]).toContain("denied 19");
  });
});

describe("symlinks, commands, opening files and binary reads", () => {
  const auth = `Bearer ${API_KEY}`;
  let ctx: ReturnType<typeof setup>;

  function mcpTool(name: string): (args: Record<string, unknown>) => Promise<unknown> {
    const registerTool = jest.spyOn(McpServer.prototype, "registerTool");
    // @ts-ignore: buildServer is private
    ctx.handler.mcpHandler.buildServer();
    const call = registerTool.mock.calls.find((c: unknown[]) => c[0] === name);
    if (!call) throw new Error(`Tool "${name}" was not registered`);
    return call[2];
  }

  afterEach(() => {
    ctx.server.close();
    ctx.handler.dispose();
    jest.restoreAllMocks();
    _prepareSimpleSearchMock.behavior = null;
  });

  describe("on a real vault directory", () => {
    let root: string;
    let vault: string;
    beforeEach(() => {
      root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guard-")));
      vault = path.join(root, "vault");
      fs.mkdirSync(path.join(vault, "Public"), { recursive: true });
      fs.mkdirSync(path.join(vault, "Private"));
      fs.mkdirSync(path.join(root, "outside"));
      fs.writeFileSync(path.join(vault, "Public", "a.md"), "a");
      fs.writeFileSync(path.join(vault, "Private", "secret.md"), "s");
      fs.writeFileSync(path.join(root, "outside", "x.md"), "x");
      fs.symlinkSync(path.join("..", "Private"), path.join(vault, "Public", "link"), "dir");
      fs.symlinkSync(path.join(vault, "Private", "secret.md"), path.join(vault, "Public", "alias.md"));
      fs.symlinkSync(path.join(root, "outside"), path.join(vault, "Public", "out"), "dir");
      ctx = setup(securitySettings());
      ctx.app.vault.adapter = new FileSystemAdapter(vault);
    });
    afterEach(() => {
      fs.rmSync(root, { recursive: true, force: true });
    });

    test("symlink resolved path: a link from an allowed folder is judged where it lands", async () => {
      const { server } = ctx;
      for (const target of ["Public/link/secret.md", "Public/alias.md"]) {
        const res = await request(server).get(`/vault/${target}`).set("Authorization", auth);
        expect([target, res.status, res.body.errorCode]).toEqual([target, 403, ACCESS_DENIED]);
      }
      // Nothing exists at the new path, so it is judged through its parent.
      ctx.app.vault.adapter._statForPath = "";
      const write = await request(server)
        .put("/vault/Public/link/new.md")
        .set("Authorization", auth)
        .set("Content-Type", "text/markdown")
        .send("x");
      expect([write.status, write.body.errorCode]).toEqual([403, ACCESS_DENIED]);
      ctx.app.vault.adapter._statForPath = undefined;
      const out = await request(server).get("/vault/Public/out/x.md").set("Authorization", auth);
      expect([out.status, out.body.errorCode]).toEqual([400, 40021]);
      await request(server).get("/vault/Public/a.md").set("Authorization", auth).expect(200);
      expectUntouched(ctx.app);
    });

    test("symlink resolved path: listing, search and tags leave out an alias of a denied note", async () => {
      const { app, server } = ctx;
      const indexed = [file("Public/a.md"), file("Public/link/secret.md"), file("Public/alias.md")];
      app.vault._files = indexed;
      app.vault._markdownFiles = indexed;
      app.vault._cachedRead = "needle";
      app.metadataCache.getFileCache = () => Object.assign(new CachedMetadata(), { tags: [{ tag: "#t" }] });
      _prepareSimpleSearchMock.behavior = () => () => {
        const r = new SearchResult();
        r.score = 1;
        r.matches = [[0, 1]];
        return r;
      };
      app.vault.adapter._exists = false;
      const listed = await request(server).get("/vault/Public/").set("Authorization", auth).expect(200);
      expect(listed.body.files).toEqual(["a.md"]);
      const found = await request(server).post("/search/simple/?query=needle").set("Authorization", auth).expect(200);
      expect(found.body.map((r: { filename: string }) => r.filename)).toEqual(["Public/a.md"]);
      const tags = await request(server).get("/tags/").set("Authorization", auth).expect(200);
      expect(tags.body.tags).toEqual([{ name: "t", count: 1 }]);
    });

    test("symlink resolved path: both the supplied and the resolved path must be allowed", async () => {
      ctx.handler.operations.guard.engine.fileRules = parseRulesFile("deny folder Public/link/**\n").grouped;
      fs.writeFileSync(path.join(vault, "Private", "ok.md"), "o");
      const res = await request(ctx.server).get("/vault/Public/link/ok.md").set("Authorization", auth);
      expect([res.status, res.body.errorCode]).toEqual([403, ACCESS_DENIED]);
      await request(ctx.server).get("/vault/Private/ok.md").set("Authorization", auth).expect(200);
    });
  });

  test("commands need a setting: REST execution is refused and audited until allowCommands is on", async () => {
    ctx = setup(securitySettings(), "");
    const command = new Command();
    command.id = "cmd";
    ctx.app.commands.commands[command.id] = command;
    const res = await request(ctx.server).post("/commands/cmd/").set("Authorization", auth);
    expect([res.status, res.body.errorCode]).toEqual([403, ACCESS_DENIED]);
    expect(ctx.app._executeCommandById).toBeUndefined();
    expect(await ctx.audit.lines()).toContain("op: command");
    const listed = await request(ctx.server).get("/commands/").set("Authorization", auth).expect(200);
    expect(listed.body.commands.map((c: Command) => c.id)).toEqual(["cmd"]);
    await expect(mcpTool("command_execute")({ commandId: "cmd" })).rejects.toThrow(/Access denied/);
    expect(ctx.app._executeCommandById).toBeUndefined();
    expect(await mcpTool("command_list")({})).toBeTruthy();

    ctx.handler.settings.allowCommands = true;
    await request(ctx.server).post("/commands/cmd/").set("Authorization", auth).expect(204);
    expect(ctx.app._executeCommandById).toEqual(["cmd"]);
    ctx.handler.settings.readOnlyMode = true;
    const readOnly = await request(ctx.server).post("/commands/cmd/").set("Authorization", auth);
    expect([readOnly.status, readOnly.body.errorCode]).toEqual([403, WRITE_DENIED]);
  });

  test("commands need a setting: off by default", () => {
    expect(SECURITY_FILTER_DEFAULTS.allowCommands).toBe(false);
  });

  test("open file filtered: a denied path is not opened over REST or MCP", async () => {
    ctx = setup(securitySettings());
    const opened: string[] = [];
    ctx.app.workspace.openLinkText = async (p: string) => {
      opened.push(p);
    };
    const res = await request(ctx.server).post("/open/Private/s.md").set("Authorization", auth);
    expect([res.status, res.body.errorCode]).toEqual([403, ACCESS_DENIED]);
    await expect(mcpTool("open_file")({ path: "Private/s.md" })).rejects.toThrow(/Access denied/);
    expect(opened).toEqual([]);
    expect(await ctx.audit.lines()).toContain("op: open");
    await request(ctx.server).post("/open/Public/a.md").set("Authorization", auth).expect(200);
    expect(opened).toEqual(["Public/a.md"]);
  });

  test("binary size leak: a denied file's size is never stated", async () => {
    ctx = setup(securitySettings());
    const big = file("Private/s.png");
    big.stat.size = 999_999_999;
    ctx.app.vault._getAbstractFileByPath = big;
    const read = mcpTool("vault_read_binary");
    const errors: string[] = [];
    for (const as of ["auto", "bytes"]) {
      errors.push(await read({ path: "Private/s.png", as }).then(String, (e: Error) => e.message));
    }
    const plain = await mcpTool("vault_read")({ path: "Private/s.png" }).then(String, (e: Error) => e.message);
    expect(errors).toEqual([plain, plain]);
    expect(plain).toMatch(/Access denied/);
  });
});
