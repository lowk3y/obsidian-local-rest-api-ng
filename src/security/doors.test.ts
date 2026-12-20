import fs from "fs";
import http from "http";
import { AddressInfo } from "net";
import path from "path";
import express from "express";
import request from "supertest";
import { McpServer } from "@modelcontextprotocol/server";

import RequestHandler from "../requestHandler";
import { AuditLogger } from "../audit/audit-logger";
import { parseRulesFile } from "../filters/rules-file";
import { STREAMABLE_EVENTS } from "../events";
import { buildSignedUrl } from "../signedUrls";
import { AuthenticationFailureLimit } from "../constants";
import { LOCAL_REST_API_PLUGIN_ID } from "../publicApi";
import { LocalRestApiSettings } from "../types";
import {
  App,
  CachedMetadata,
  Command,
  PluginManifest,
  SearchResult,
  TFile,
  _prepareSimpleSearchMock,
} from "../../mocks/obsidian";

const API_KEY = "key";
const auth = `Bearer ${API_KEY}`;
const CANARY = { content: "cnry-content-7f3", name: "cnry-name-7f3", tag: "cnry-tag-7f3" };
const DENIED = `Private/${CANARY.name}.md`;
const ALLOWED = "Public/a.md";
const OTHER = "Public/b.md";

function tfile(filePath: string): TFile {
  const f = new TFile();
  f.path = filePath;
  f.basename = path.basename(filePath, path.extname(filePath));
  f.extension = path.extname(filePath).slice(1);
  return f;
}

/** A vault whose files, contents, tags and links differ by path. */
function canaryVault(app: App): Record<string, TFile> {
  const files: Record<string, TFile> = {
    [ALLOWED]: tfile(ALLOWED),
    [OTHER]: tfile(OTHER),
    [DENIED]: tfile(DENIED),
  };
  const contents: Record<string, string> = {
    [ALLOWED]: "# A\n\nshared words\n",
    [OTHER]: "# B\n\nshared words\n",
    [DENIED]: `# Secret\n\nshared words ${CANARY.content}\n`,
  };
  const caches: Record<string, CachedMetadata> = {
    [ALLOWED]: Object.assign(new CachedMetadata(), { tags: [{ tag: "#public" }] }),
    [OTHER]: new CachedMetadata(),
    [DENIED]: Object.assign(new CachedMetadata(), { tags: [{ tag: `#${CANARY.tag}` }] }),
  };
  const bytes = (p: string) => Buffer.from(contents[p] ?? "");
  const isFolder = (p: string) => Object.keys(files).some((f) => f.startsWith(p + "/"));
  app.vault.getFiles = () => Object.values(files);
  app.vault.getMarkdownFiles = () => Object.values(files).filter((f) => f.extension === "md");
  // @ts-ignore: the mock returns TFile | null
  app.vault.getAbstractFileByPath = (p: string) => files[p] ?? null;
  app.vault.read = async (f: TFile) => contents[f.path] ?? "";
  app.vault.cachedRead = async (f: TFile) => contents[f.path] ?? "";
  app.vault.adapter.read = async (p: string) => contents[p] ?? "";
  app.vault.adapter.readBinary = async (p: string) => {
    const b = bytes(p);
    return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  };
  app.vault.adapter.exists = async (p: string) => p in files || isFolder(p);
  // @ts-ignore: the mock Stat type
  app.vault.adapter.stat = async (p: string) =>
    p in files ? { type: "file" } : isFolder(p) ? { type: "folder" } : null;
  app.metadataCache.getFileCache = (f: TFile) => caches[f.path] ?? null;
  app.metadataCache.resolvedLinks = {
    [ALLOWED]: { [DENIED]: 1, [OTHER]: 1 },
    [DENIED]: { [ALLOWED]: 1 },
  };
  app.workspace.getActiveFile = () => files[DENIED];
  // @ts-ignore: the mock FileManager has no renameFile
  app.fileManager.renameFile = async () => undefined;
  // @ts-ignore: the mock Vault has no copy
  app.vault.copy = async (_f: TFile, p: string) => tfile(p);
  _prepareSimpleSearchMock.behavior = (query: string) => (text: string) => {
    const at = text.indexOf(query);
    if (at === -1) return null;
    const r = new SearchResult();
    r.score = 1;
    r.matches = [[at, at + query.length]];
    return r;
  };
  return files;
}

function memoryAudit(): { logger: AuditLogger; text: () => Promise<string> } {
  const files: Record<string, string> = {};
  const adapter = {
    exists: async (p: string) => p in files,
    stat: async (p: string) => (p in files ? { size: files[p].length } : null),
    mkdir: async () => undefined,
    write: async (p: string, d: string) => void (files[p] = d),
    append: async (p: string, d: string) => void (files[p] += d),
    read: async (p: string) => files[p] ?? "",
  };
  // @ts-ignore: a minimal stand-in for DataAdapter
  const logger = new AuditLogger(adapter, "plugin");
  return {
    logger,
    text: async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return Object.values(files).join("");
    },
  };
}

interface World {
  app: App;
  handler: RequestHandler;
  server: http.Server;
  base: string;
  audit: ReturnType<typeof memoryAudit>;
  files: Record<string, TFile>;
  tool: (name: string) => (args: Record<string, unknown>) => Promise<{ content: { text?: string }[] }>;
  toolNames: () => string[];
  /** MCP resources and prompts the server registers: key and a way to read it. */
  mcpExtras: () => Array<[string, () => Promise<unknown>]>;
}

async function world(overrides: Partial<LocalRestApiSettings> = {}): Promise<World> {
  const app = new App();
  const files = canaryVault(app);
  const settings: LocalRestApiSettings = {
    apiKey: API_KEY,
    crypto: { cert: "cert", privateKey: "privateKey", publicKey: "publicKey" },
    port: 1,
    insecurePort: 2,
    enableInsecureServer: false,
    enableSignedUrls: true,
    securityFilterEnabled: true,
    defaultPolicy: "allow",
    readOnlyMode: false,
    globalAllowTag: "#ai-allow",
    globalDenyTag: "#ai-deny",
    ...overrides,
  };
  // @ts-ignore: the mock App does not match the full interface
  const handler = new RequestHandler(app, new PluginManifest(), settings);
  handler.setupRouter();
  handler.operations.guard.engine.fileRules = parseRulesFile("deny folder Private/**\n").grouped;
  const audit = memoryAudit();
  handler.operations.guard.audit = audit.logger;
  const server = http.createServer(handler.api);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const registerTool = jest.spyOn(McpServer.prototype, "registerTool");
  const registerResource = jest.spyOn(McpServer.prototype, "registerResource");
  const registerPrompt = jest.spyOn(McpServer.prototype, "registerPrompt");
  // @ts-ignore: buildServer is private
  handler.mcpHandler.buildServer();
  // @ts-ignore: private; tool calls made here do not arrive over HTTP
  jest.spyOn(handler.mcpHandler, "baseUrlFromRequest").mockReturnValue(base);
  const tool = (name: string) => {
    const call = registerTool.mock.calls.find((c: unknown[]) => c[0] === name);
    if (!call) throw new Error(`Tool "${name}" was not registered`);
    return call[2] as (args: Record<string, unknown>) => Promise<{ content: { text?: string }[] }>;
  };
  const toolNames = () => [...new Set(registerTool.mock.calls.map((c: unknown[]) => c[0] as string))].sort();
  const mcpExtras = (): Array<[string, () => Promise<unknown>]> => [
    ...registerResource.mock.calls.map((c: unknown[]): [string, () => Promise<unknown>] => [
      `mcp-resource ${c[0] as string}`,
      () => (c[3] as (uri: URL, v: unknown) => Promise<unknown>)(new URL(typeof c[1] === "string" ? c[1] : "obsidian://x"), {}),
    ]),
    ...registerPrompt.mock.calls.map((c: unknown[]): [string, () => Promise<unknown>] => [
      `mcp-prompt ${c[0] as string}`,
      () => (c[2] as (a: unknown) => Promise<unknown>)({}),
    ]),
  ];
  return { app, handler, server, base, audit, files, tool, toolNames, mcpExtras };
}

async function close(w: World | undefined, restore = true): Promise<void> {
  if (!w) return;
  w.handler.events.dispose();
  w.server.closeAllConnections();
  await new Promise((resolve) => w.server.close(resolve));
  w.handler.dispose();
  if (!restore) return;
  jest.restoreAllMocks();
  _prepareSimpleSearchMock.behavior = null;
}

/** An SSE reader: `next()` resolves with the next data event's payload. */
function openStream(url: string): Promise<{ next: () => Promise<Record<string, unknown>>; close: () => void }> {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (response) => {
      const queued: Record<string, unknown>[] = [];
      const waiting: ((data: Record<string, unknown>) => void)[] = [];
      let buffer = "";
      response.setEncoding("utf-8");
      response.on("data", (chunk: string) => {
        buffer += chunk;
        let boundary: number;
        while ((boundary = buffer.indexOf("\n\n")) !== -1) {
          const block = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const dataLine = block.split("\n").find((line) => line.startsWith("data:"));
          if (!dataLine) continue;
          const data = JSON.parse(dataLine.slice(5)) as Record<string, unknown>;
          const waiter = waiting.shift();
          if (waiter) waiter(data);
          else queued.push(data);
        }
      });
      resolve({
        next: () =>
          new Promise((r) => {
            const ready = queued.shift();
            if (ready) r(ready);
            else waiting.push(r);
          }),
        close: () => req.destroy(),
      });
    });
    req.on("error", reject);
  });
}

async function stream(w: World, emitter: string, event: string) {
  const res = await request(w.server).post(`/events/${emitter}/${event}/`).set("Authorization", auth).expect(201);
  const url = new URL(res.body.url as string);
  return openStream(`${w.base}${url.pathname}${url.search}`);
}

function emit(w: World, emitter: string, event: string, ...args: unknown[]): void {
  const source = emitter === "vault" ? w.app.vault : emitter === "metadataCache" ? w.app.metadataCache : w.app.workspace;
  source._emit(event, ...args);
}

function expectNoCanary(label: string, text: string): void {
  for (const part of Object.values(CANARY)) {
    expect([label, text.includes(part)]).toEqual([label, false]);
  }
}

describe("events, signed URLs, extensions and metadata", () => {
  let w: World;
  afterEach(async () => {
    await close(w);
  });

  test("events filtered: no event for a denied path, from any emitter, including renames and non-markdown files", async () => {
    w = await world();
    const allowed = w.files[ALLOWED];
    const deniedPng = tfile("Private/pic.png");
    const into = tfile(DENIED);
    const outOf = tfile(OTHER);
    const cases: Array<[string, string, unknown[]]> = [
      ["vault", "create", [w.files[DENIED]]],
      ["vault", "create", [deniedPng]],
      ["vault", "modify", [w.files[DENIED]]],
      ["vault", "delete", [w.files[DENIED]]],
      ["vault", "delete", [deniedPng]],
      ["vault", "rename", [into, ALLOWED]],
      ["vault", "rename", [outOf, DENIED]],
      ["metadataCache", "changed", [w.files[DENIED]]],
      ["metadataCache", "deleted", [w.files[DENIED], new CachedMetadata()]],
      ["workspace", "file-open", [w.files[DENIED]]],
    ];
    for (const [emitter, event, args] of cases) {
      const s = await stream(w, emitter, event);
      emit(w, emitter, event, ...args);
      // An allowed sentinel: the first thing through must be it.
      emit(w, emitter, event, ...(event === "rename" ? [allowed, OTHER] : event === "deleted" ? [allowed, new CachedMetadata()] : [allowed]));
      const first = await s.next();
      s.close();
      expect([emitter, event, first.path]).toEqual([emitter, event, ALLOWED]);
      expectNoCanary(`${emitter}/${event}`, JSON.stringify(first));
    }
  });

  test("events audited: every subscription, signed or not, writes an audit line", async () => {
    w = await world();
    await request(w.server).post("/events/vault/modify/").set("Authorization", auth).expect(201);
    await w.tool("events_get_listener_url")({ emitter: "metadataCache", event: "changed" });
    const log = await w.audit.text();
    expect(log).toMatch(/subscription.*vault\/modify.*door: rest/);
    expect(log).toMatch(/subscription.*metadataCache\/changed.*door: mcp/);
    expect(log).toMatch(/subscriber: \S+/);
  });

  test("signed urls and extensions filtered: minting is judged before a URL exists", async () => {
    w = await world();
    await expect(w.tool("vault_get_download_url")({ path: DENIED })).rejects.toThrow(/Access denied/);
    await expect(w.tool("vault_get_upload_url")({ path: DENIED })).rejects.toThrow(/Access denied/);
    await expect(w.tool("vault_read_binary")({ path: DENIED })).rejects.toThrow(/Access denied/);
    const ok = await w.tool("vault_get_download_url")({ path: ALLOWED });
    expect(JSON.stringify(ok)).toContain("sig=");
  });

  test("signed urls and extensions filtered: read-only refuses minting an upload URL", async () => {
    w = await world({ readOnlyMode: true });
    await expect(w.tool("vault_get_upload_url")({ path: ALLOWED })).rejects.toThrow(/Access denied/);
  });

  test("signed urls and extensions filtered: redeeming a signed URL goes through the guard", async () => {
    w = await world();
    const get = buildSignedUrl(w.base, DENIED, w.handler.urlSigner.sign("GET", DENIED, 60));
    const getRes = await request(w.server).get(new URL(get).pathname + new URL(get).search);
    expect(getRes.status).toBe(403);
    expectNoCanary("signed GET", getRes.text);
    const put = buildSignedUrl(w.base, DENIED, w.handler.urlSigner.sign("PUT", DENIED, 60));
    const putRes = await request(w.server)
      .put(new URL(put).pathname + new URL(put).search)
      .set("Content-Type", "text/markdown")
      .send("x");
    expect(putRes.status).toBe(403);
    // The allowed counterpart redeems.
    const okUrl = buildSignedUrl(w.base, ALLOWED, w.handler.urlSigner.sign("GET", ALLOWED, 60));
    await request(w.server).get(new URL(okUrl).pathname + new URL(okUrl).search).expect(200);
  });

  test("signed urls and extensions filtered: extensions are refused unless allowUnfilteredExtensions is on", async () => {
    w = await world();
    const manifest = Object.assign(new PluginManifest(), { id: "ext", name: "Ext", version: "1" });
    // @ts-ignore: mock manifest
    expect(() => w.handler.registerApiExtension(manifest)).toThrow(/allowUnfilteredExtensions/);
    await close(w);
    w = await world({ allowUnfilteredExtensions: true });
    // @ts-ignore: mock manifest
    expect(w.handler.registerApiExtension(manifest)).toBeDefined();
  });

  test("extension switch at every entry point: each public registry refuses while extensions are off", async () => {
    const attempts = (h: RequestHandler): Array<[string, () => unknown]> => [
      ["mcp registerTool", () => h.mcpHandler.registerTool("x_tool", "d", {}, async () => "")],
      ["mcp registerToolDefinition", () => h.mcpHandler.registerToolDefinition({ name: "x_def", description: "d", callback: async () => ({ content: [] }) })],
      ["mcp registerResource", () => h.mcpHandler.registerResource({ name: "x_res", uri: "x://r", read: async () => ({ contents: [] }) })],
      ["mcp registerResourceTemplate", () => h.mcpHandler.registerResourceTemplate({ name: "x_tpl", uriTemplate: "x://{id}", read: async () => ({ contents: [] }) })],
      ["mcp registerPrompt", () => h.mcpHandler.registerPrompt({ name: "x_prompt", callback: async () => ({ messages: [] }) })],
      ["events addExtensionEvent", () => h.events.addExtensionEvent("x-ext", "ev", { source: w.app.workspace, serialize: () => ({}) })],
      ["vaultSubresources register", () => h.vaultSubresources.register("x-sub", express.Router())],
      ["stateRegistry add", () => h.stateRegistry.add("x-ext", { description: "d", read: async () => ({}) })],
    ];
    w = await world();
    for (const [label, attempt] of attempts(w.handler)) {
      expect([label, (() => { try { attempt(); return "registered"; } catch (e) { return String(e); } })()]).toEqual([
        label,
        expect.stringMatching(/allowUnfilteredExtensions/),
      ]);
    }
    // Built-in MCP resources still register at startup.
    expect(w.mcpExtras().map(([k]) => k)).toEqual(expect.arrayContaining(["mcp-resource openapi-spec", "mcp-resource server-status"]));
    await close(w);
    w = await world({ allowUnfilteredExtensions: true });
    for (const [label, attempt] of attempts(w.handler)) {
      expect([label, (() => { try { attempt(); return "registered"; } catch (e) { return String(e); } })()]).toEqual([label, "registered"]);
    }
  });

  test("metadata leak: a denied note never appears in an allowed note's metadata or as the active file", async () => {
    w = await world();
    const note = await request(w.server)
      .get(`/vault/${ALLOWED}`)
      .set("Authorization", auth)
      .set("Accept", "application/vnd.olrapi.note+json")
      .expect(200);
    expect(note.body.links).toEqual([OTHER]);
    expect(note.body.backlinks).toEqual([]);
    expectNoCanary("note json", note.text);

    const logic = await request(w.server)
      .post("/search/")
      .set("Authorization", auth)
      .set("Content-Type", "application/vnd.olrapi.jsonlogic+json")
      .send({ var: "backlinks" });
    expectNoCanary("jsonlogic backlinks", logic.text);
    const linkSearch = await request(w.server)
      .post("/search/")
      .set("Authorization", auth)
      .set("Content-Type", "application/vnd.olrapi.jsonlogic+json")
      .send({ var: "links" });
    expectNoCanary("jsonlogic links", linkSearch.text);

    const active = await request(w.server).get("/active/").set("Authorization", auth);
    expect(active.status).toBe(403);
    expectNoCanary("GET /active/", JSON.stringify(active.headers) + active.text);
    await expect(w.tool("active_file_get_path")({})).rejects.toThrow(/Access denied/);
    await expect(w.tool("active_file_get_path")({})).rejects.not.toThrow(new RegExp(CANARY.name));
  });

  test("getAPI finds the NG plugin id", () => {
    w = undefined;
    const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "../../manifest.json"), "utf8")) as { id: string };
    expect(LOCAL_REST_API_PLUGIN_ID).toBe(manifest.id);
    const generated = fs.readFileSync(path.join(__dirname, "../../publicApi.js"), "utf8");
    expect(generated).toContain(`"${manifest.id}"`);
  });

  test("existence oracle: a missing path under a denied folder answers like an existing denied note", async () => {
    w = await world();
    const existing = await request(w.server).get(`/vault/${DENIED}`).set("Authorization", auth);
    const missing = await request(w.server).get("/vault/Private/nothing-here.md").set("Authorization", auth);
    expect([existing.status, existing.body]).toEqual([missing.status, missing.body]);
    expect(missing.status).toBe(403);
    // Allowed folders still list.
    const listing = await request(w.server).get("/vault/Public/").set("Authorization", auth).expect(200);
    expect(listing.body.files).toEqual(["a.md", "b.md"]);
  });

  test("write judged inside lock: a write queued behind one that denies the note is refused", async () => {
    w = await world();
    const ops = w.handler.operations;
    const cache = Object.assign(new CachedMetadata(), { tags: [] as { tag: string }[] });
    w.app.metadataCache.getFileCache = () => cache;
    let modified = 0;
    w.app.vault.modify = async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
      modified++;
      // The first write tags the note #ai-deny.
      cache.tags = [{ tag: "#ai-deny" }];
    };
    const first = ops.writeFileContent(ALLOWED, "x");
    const second = ops.writeFileContent(ALLOWED, "y");
    await first;
    await expect(second).rejects.toThrow(/Access denied/);
    expect(modified).toBe(1);
  });
});

/**
 * Every response body, header and event payload one call of a door produced. A call
 * also proves its door ran: it throws when the door's expected answer is not observed.
 */
type Call = (w: World) => Promise<string>;

type Res = request.Response;
const expectAnswer = (label: string, res: Res, status: number, check?: (res: Res) => boolean): void => {
  if (res.status !== status || (check && !check(res))) {
    throw new Error(`${label}: expected ${status}${check ? " and its answer" : ""}, got ${res.status} ${res.text.slice(0, 200)}`);
  }
};
const rest =
  (build: (s: request.SuperTest<request.Test>) => request.Test, status: number, check?: (res: Res) => boolean, key: string | null = API_KEY): Call =>
  async (w) => {
    const req = build(request(w.server));
    const res = await (key === null ? req : req.set("Authorization", `Bearer ${key}`));
    expectAnswer(`${req.method} ${req.url}`, res, status, check);
    return JSON.stringify(res.headers) + res.text;
  };
const many = (...calls: Call[]): Call => async (w) => {
  const out: string[] = [];
  for (const call of calls) out.push(await call(w));
  return out.join("\n");
};
const mcp = (name: string, args: Record<string, unknown>, outcome: "ok" | "refused" = "ok"): Call => async (w) => {
  let result: string;
  try {
    result = JSON.stringify(await w.tool(name)(args));
    if (outcome === "refused") throw new Error(`${name}: expected a refusal, got ${result.slice(0, 200)}`);
  } catch (e) {
    if (outcome === "ok") throw e;
    result = String(e);
    if (!/Access denied/.test(result)) throw new Error(`${name}: expected Access denied, got ${result}`);
  }
  return result;
};
const extra = (key: string): Call => async (w) => {
  const read = w.mcpExtras().find(([k]) => k === key)?.[1];
  if (!read) throw new Error(`${key} is not registered`);
  return JSON.stringify(await read());
};
/** Subscribe, emit for the denied note, then the allowed one; the first payload must be the allowed one. */
const event = (emitter: string, name: string): Call => async (w) => {
  const st = await stream(w, emitter, name);
  const args = (file: TFile, other: string) =>
    name === "rename" ? [file, other]
    : name === "active-leaf-change" ? [{ view: { file, getViewType: () => "markdown" } }]
    : [file, new CachedMetadata()];
  emit(w, emitter, name, ...args(w.files[DENIED], ALLOWED));
  emit(w, emitter, name, ...args(w.files[ALLOWED], OTHER));
  const first = await st.next();
  st.close();
  const expected = ["resolved", "layout-change"].includes(name) ? null : ALLOWED;
  if (first.event !== name || first.path !== expected) throw new Error(`event ${emitter}/${name}: got ${JSON.stringify(first)}`);
  return JSON.stringify(first);
};
/** Run `call` with the allowed note as the active file. */
const withActive = (call: Call): Call => async (w) => {
  w.app.workspace.getActiveFile = () => w.files[ALLOWED];
  try {
    return await call(w);
  } finally {
    w.app.workspace.getActiveFile = () => w.files[DENIED];
  }
};
/** Run `call` with a sub-resource registered, switching extensions on just for that. */
const withSubresource = (call: Call): Call => async (w) => {
  const settings = w.handler.operations.settings;
  const router = express.Router();
  router.get("/", (_req, res) => void res.json({ subresource: "answered" }));
  settings.allowUnfilteredExtensions = true;
  w.handler.vaultSubresources.register("x-sub", router);
  settings.allowUnfilteredExtensions = false;
  try {
    return await call(w);
  } finally {
    w.handler.vaultSubresources.unregister("x-sub", router);
  }
};
const jsonLogic = (query: unknown) =>
  rest((s) => s.post("/search/").set("Content-Type", "application/vnd.olrapi.jsonlogic+json").send(query as object), 200);
const malformed = (type: string) =>
  rest((s) => s.put(`/vault/${OTHER}`).set("Content-Type", type).send("{not json"), 400);
/** Wrong keys until this route's limiter answers 429 (the limit is shared, so it may already be spent). */
const badKeys = (route: string): Call => async (w) => {
  for (let i = 0; i <= AuthenticationFailureLimit; i++) {
    const res = await request(w.server).post(route).set("Authorization", "Bearer wrong").set("Content-Type", "application/json").send({});
    if (res.status === 429) return res.text;
    expectAnswer(`POST ${route} (wrong key)`, res, 401);
  }
  throw new Error(`POST ${route}: no 429 after ${AuthenticationFailureLimit + 1} wrong keys`);
};
const preflight = (route: string) =>
  rest((s) => s.options(route).set("Origin", "http://example.test").set("Access-Control-Request-Method", "PUT"), 204, (res) => res.headers["access-control-allow-origin"] !== undefined, null);
const mcpPost = (headers: Record<string, string>, body: string | object, status: number, check?: (res: Res) => boolean, key: string | null = API_KEY) =>
  rest((s) => {
    let req = s.post("/mcp/").set("Content-Type", "application/json").set("Accept", "application/json, text/event-stream");
    for (const [k, v] of Object.entries(headers)) req = req.set(k, v);
    return req.send(body);
  }, status, check, key);

type Door = ({ guarded: string } | { exempt: string }) & { call?: Call };

/**
 * Every door: REST route, answering middleware, MCP tool, resource and prompt, and event,
 * as "guarded" (with the test that proves it) or "exempt" (with why), and how to call it.
 * A door missing here fails "door table complete"; one without a call, or whose call does
 * not see its door's answer, fails "sweep reaches every door".
 */
const DOORS: Record<string, Door> = {
  // REST routes
  "get,put,patch,post,delete /active/*": {
    guarded: "metadata leak",
    call: many(
      rest((s) => s.get("/active/"), 403),
      withActive(
        many(
          rest((s) => s.get("/active/"), 200),
          rest((s) => s.put("/active/").set("Content-Type", "text/markdown").send("x"), 204),
          rest((s) => s.patch("/active/").set("Content-Type", "application/json").send({ targetType: "heading", target: ["A"], operation: "append", content: "x" }), 200),
          rest((s) => s.post("/active/").set("Content-Type", "text/markdown").send("x"), 204),
          rest((s) => s.delete("/active/"), 204),
        ),
      ),
    ),
  },
  "get,put,patch,post,delete,_all /vault/*": {
    guarded: "sweep reaches every door",
    call: many(
      rest((s) => s.get("/vault/"), 200),
      rest((s) => s.get("/vault/Private/"), 404),
      rest((s) => s.get(`/vault/${ALLOWED}`), 200),
      rest((s) => s.get(`/vault/${ALLOWED}`).set("Accept", "application/vnd.olrapi.note+json"), 200),
      rest((s) => s.get(`/vault/${ALLOWED}`).set("Accept", "application/vnd.olrapi.document-map+json"), 200),
      rest((s) => s.put(`/vault/${OTHER}`).set("Content-Type", "text/markdown").send("x"), 204),
      rest((s) => s.post(`/vault/${OTHER}`).set("Content-Type", "text/markdown").send("x"), 204),
      rest((s) => s.patch(`/vault/${OTHER}`).set("Content-Type", "application/json").send({ targetType: "heading", target: ["B"], operation: "append", content: "x" }), 200),
      rest((s) => s.move(`/vault/${OTHER}`).set("Destination", "Public/c.md"), 204),
      rest((s) => s.copy(`/vault/${ALLOWED}`).set("Destination", "Public/d.md"), 204),
      rest((s) => s.delete(`/vault/${OTHER}`), 204),
    ),
  },
  "get /tags/": { guarded: "sweep reaches every door", call: rest((s) => s.get("/tags/"), 200) },
  "get /commands/": { exempt: "command names only, no vault data", call: rest((s) => s.get("/commands/"), 200) },
  "post /commands/:commandId/": { guarded: "commands need a setting", call: rest((s) => s.post("/commands/cmd/"), 403) },
  "post /search/": {
    guarded: "sweep reaches every door",
    call: many(jsonLogic({ var: "links" }), jsonLogic({ var: "backlinks" }), jsonLogic({ var: "tags" }), jsonLogic({ var: "path" })),
  },
  "post /search/simple/": { guarded: "sweep reaches every door", call: rest((s) => s.post("/search/simple/?query=shared"), 200, (r) => r.text.includes(ALLOWED)) },
  "_all /events/,/events/:emitter/": { exempt: "lists event names only", call: rest((s) => s.get("/events/"), 400, (r) => "supportedEvents" in r.body) },
  "post /events/:emitter/:event/": { guarded: "events audited", call: rest((s) => s.post("/events/vault/modify/"), 201) },
  "get /events/:emitter/:event/:id/": { guarded: "events filtered", call: event("vault", "modify") },
  "post /open/*": { guarded: "open file filtered", call: many(rest((s) => s.post(`/open/${ALLOWED}`), 200), rest((s) => s.post(`/open/${DENIED}`), 403)) },
  "get /obsidian-local-rest-api.crt": { exempt: "the server's public certificate", call: rest((s) => s.get("/obsidian-local-rest-api.crt"), 200) },
  "get /openapi.yaml": { exempt: "static API description", call: rest((s) => s.get("/openapi.yaml"), 200, (r) => r.text.includes("openapi:")) },
  "get /openapi.json": { exempt: "static API description", call: rest((s) => s.get("/openapi.json"), 200, (r) => "openapi" in r.body) },
  "get /": { exempt: "server status, no vault data", call: rest((s) => s.get("/"), 200, (r) => r.body.authenticated === true) },
  "_all /mcp/": {
    guarded: "sweep reaches every door",
    // A sessionless tools/call through the whole HTTP stack.
    call: mcpPost(
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "vault_list" },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "vault_list",
          arguments: {},
          _meta: {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { name: "sweep", version: "1" },
            "io.modelcontextprotocol/clientCapabilities": {},
          },
        },
      },
      200,
      (r) => r.text.includes("Public/"),
    ),
  },
  // Middleware that can answer a request on its own, by position in the stack.
  "middleware /mcp 0 corsMiddleware /": {
    exempt: "CORS headers only",
    call: mcpPost({ Origin: "http://example.test" }, {}, 401, (r) => r.headers["access-control-allow-origin"] !== undefined, null),
  },
  "middleware /mcp 1 <anonymous> /": { exempt: "answers 429 to repeated bad keys", call: badKeys("/mcp/") },
  "middleware /mcp 2 <anonymous> /": { exempt: "answers 401 without a key", call: mcpPost({}, {}, 401, undefined, null) },
  "middleware /mcp 3 jsonParser /": { exempt: "parses the body", call: mcpPost({}, "{not json", 400) },
  "middleware /mcp 4 <anonymous> /": {
    exempt: "answers 400 to an unknown MCP version",
    call: mcpPost({ "MCP-Protocol-Version": "1999-01-01" }, { jsonrpc: "2.0", id: 1, method: "tools/list" }, 400, (r) => /Unsupported MCP-Protocol-Version/.test(r.text)),
  },
  "middleware 0 query /": { exempt: "Express built-in", call: rest((s) => s.post("/search/simple/?query=shared"), 200, (r) => r.text.includes(ALLOWED)) },
  "middleware 1 expressInit /": { exempt: "Express built-in", call: rest((s) => s.get("/"), 200, (r) => r.headers["x-powered-by"] === "Express") },
  "middleware 2 <anonymous> /": { exempt: "verbose request logging", call: rest((s) => s.get("/"), 200) },
  "middleware 3 responseTime /": { exempt: "timing header", call: rest((s) => s.get("/"), 200, (r) => r.headers["x-response-time"] !== undefined) },
  "middleware 4 corsMiddleware /": { exempt: "CORS headers only", call: preflight("/vault/") },
  "middleware 5 <anonymous> /": { exempt: "answers 429 to repeated bad keys", call: badKeys("/search/") },
  "middleware 6 bound authenticationMiddleware /": { exempt: "answers 401 without a key", call: rest((s) => s.get("/vault/"), 401, undefined, null) },
  "middleware 7 <anonymous> /": {
    exempt: "defaults a missing Content-Type",
    call: rest((s) => s.put(`/vault/${OTHER}`).set("Content-Type", "").send(Buffer.from("x")), 204),
  },
  "middleware 8 jsonParser /": { exempt: "parses the body", call: malformed("application/json") },
  "middleware 9 jsonParser /": { exempt: "parses the body", call: malformed("application/vnd.olrapi.note+json") },
  "middleware 10 jsonParser /": { exempt: "parses the body", call: malformed("application/vnd.olrapi.jsonlogic+json") },
  "middleware 11 jsonParser /": { exempt: "parses the body", call: malformed("application/vnd.olrapi.patch-instruction+json") },
  "middleware 12 textParser /": { exempt: "parses the body", call: rest((s) => s.put(`/vault/${OTHER}`).set("Content-Type", "text/markdown").send("x"), 204) },
  "middleware 13 rawParser /": { exempt: "parses the body", call: rest((s) => s.put(`/vault/${OTHER}`).set("Content-Type", "application/octet-stream").send(Buffer.from("x")), 204) },
  "middleware 14 <anonymous> /": {
    guarded: "extension switch at every entry point",
    call: withSubresource(rest((s) => s.get(`/vault/${ALLOWED}/x-sub/`), 200, (r) => r.body.subresource === "answered")),
  },
  "middleware 15 <anonymous> /active": { guarded: "metadata leak", call: rest((s) => s.get("/active/"), 403, (r) => r.headers["content-location"] === undefined) },
  "middleware 16 <anonymous> /": { exempt: "answers 404 only", call: rest((s) => s.get("/nothing-here/"), 404) },
  "middleware 17 <anonymous> /": {
    exempt: "maps errors to status codes, no vault data",
    call: rest((s) => s.get("/vault/Private/x.md"), 403, (r) => r.body.errorCode === 40300),
  },
  // MCP tools
  "mcp vault_list": { guarded: "sweep reaches every door", call: many(mcp("vault_list", {}), mcp("vault_list", { path: "Private" })) },
  "mcp vault_read": { guarded: "mcp read filtered", call: mcp("vault_read", { path: ALLOWED }) },
  "mcp vault_read_binary": { guarded: "binary size leak", call: many(mcp("vault_read_binary", { path: ALLOWED }), mcp("vault_read_binary", { path: DENIED, as: "bytes" }, "refused")) },
  "mcp vault_get_document_map": { guarded: "mcp read filtered", call: mcp("vault_get_document_map", { path: ALLOWED }) },
  "mcp vault_write": { guarded: "mcp read-only", call: mcp("vault_write", { path: OTHER, content: "x" }) },
  "mcp vault_append": { guarded: "mcp read-only", call: mcp("vault_append", { path: OTHER, content: "x" }) },
  "mcp vault_patch": {
    guarded: "mcp read-only",
    call: mcp("vault_patch", { path: OTHER, targetType: "heading", target: ["B"], operation: "append", content: "x" }),
  },
  "mcp vault_delete": { guarded: "mcp read-only", call: mcp("vault_delete", { path: OTHER }) },
  "mcp vault_move": { guarded: "move copy both ends", call: mcp("vault_move", { path: OTHER, destination: "Public/e.md" }) },
  "mcp vault_copy": { guarded: "move copy both ends", call: mcp("vault_copy", { path: ALLOWED, destination: "Public/f.md" }) },
  "mcp active_file_get_path": {
    guarded: "metadata leak",
    call: many(mcp("active_file_get_path", {}, "refused"), withActive(mcp("active_file_get_path", {}))),
  },
  "mcp search_query": {
    guarded: "sweep reaches every door",
    call: many(mcp("search_query", { query: { var: "backlinks" } }), mcp("search_query", { query: { var: "tags" } })),
  },
  "mcp search_simple": { guarded: "sweep reaches every door", call: mcp("search_simple", { query: "shared" }) },
  "mcp tag_list": { guarded: "sweep reaches every door", call: mcp("tag_list", {}) },
  "mcp command_list": { exempt: "command names only", call: mcp("command_list", {}) },
  "mcp command_execute": { guarded: "commands need a setting", call: mcp("command_execute", { commandId: "cmd" }, "refused") },
  "mcp open_file": { guarded: "open file filtered", call: many(mcp("open_file", { path: ALLOWED }), mcp("open_file", { path: DENIED }, "refused")) },
  "mcp vault_get_download_url": { guarded: "signed urls and extensions filtered", call: mcp("vault_get_download_url", { path: ALLOWED }) },
  "mcp vault_get_upload_url": { guarded: "signed urls and extensions filtered", call: mcp("vault_get_upload_url", { path: OTHER }) },
  "mcp events_get_listener_url": { guarded: "events audited", call: mcp("events_get_listener_url", { emitter: "vault", event: "modify" }) },
  // MCP resources and prompts
  "mcp-resource openapi-spec": { exempt: "static API description", call: extra("mcp-resource openapi-spec") },
  "mcp-resource server-status": { exempt: "server status, no vault data", call: extra("mcp-resource server-status") },
  // Events
  ...Object.fromEntries(
    Object.entries(STREAMABLE_EVENTS).flatMap(([emitter, events]) =>
      (events as readonly string[]).map((name): [string, Door] => [
        `event ${emitter}/${name}`,
        ["resolved", "layout-change"].includes(name)
          ? { exempt: "carries no path or file", call: event(emitter, name) }
          : { guarded: name === "active-leaf-change" ? "sweep reaches every door" : "events filtered", call: event(emitter, name) },
      ]),
    ),
  ),
};

type Handle = ((...args: unknown[]) => unknown) & { stack?: Layer[] };
type Layer = {
  route?: { path: string | string[]; methods: Record<string, boolean> };
  handle: Handle;
  name: string;
  regexp: RegExp;
};

const ROOT_MOUNT = "^\\/?(?=\\/|$)";

/** Routes as "methods path"; other middleware as "middleware [router] index name mount". */
function doorLayers(stack: Layer[], router = ""): Array<[string, Layer]> {
  const keys: Array<[string, Layer]> = [];
  let index = 0;
  for (const layer of stack) {
    if (layer.route) {
      const methods = Object.keys(layer.route.methods).join(",").replace(/acl,bind,.*unsubscribe/, "_all");
      const paths = ([] as string[]).concat(layer.route.path).map((p) => router + p);
      keys.push([`${methods} ${paths.join(",")}`, layer]);
    } else if (layer.name === "router" && layer.handle.stack) {
      const mount = layer.regexp.source === ROOT_MOUNT ? "" : "/mcp";
      keys.push(...doorLayers(layer.handle.stack, mount));
    } else {
      const mount = layer.regexp.source === ROOT_MOUNT ? "/" : layer.regexp.source.replace(/^\^\\(\/[a-z]+)\\\/\?.*$/, "$1");
      keys.push([`middleware${router ? ` ${router}` : ""} ${index++} ${layer.name} ${mount}`, layer]);
    }
  }
  return keys;
}

function allDoors(w: World): string[] {
  const app = w.handler.api as unknown as { _router: { stack: Layer[] } };
  return [
    ...doorLayers(app._router.stack).map(([key]) => key),
    ...w.toolNames().map((n) => `mcp ${n}`),
    ...w.mcpExtras().map(([k]) => k),
    ...Object.entries(STREAMABLE_EVENTS).flatMap(([e, evs]) => (evs as readonly string[]).map((ev) => `event ${e}/${ev}`)),
    // @ts-ignore: private registry of extension sub-resources
    ...[...w.handler.vaultSubresources.routers.keys()].map((n: string) => `subresource ${n}`),
  ];
}

describe("door table", () => {
  let w: World;
  afterEach(async () => {
    await close(w);
  });

  test("door table complete: every route, middleware, MCP tool, resource, prompt and event is classified", async () => {
    w = await world();
    const doors = allDoors(w);
    expect(doors.filter((d) => !(d in DOORS))).toEqual([]);
    expect(Object.keys(DOORS).filter((d) => !doors.includes(d))).toEqual([]);
    const sources = ["doors.test.ts", "vaultGuard.test.ts"].map((f) => fs.readFileSync(path.join(__dirname, f), "utf8")).join("\n");
    for (const [door, entry] of Object.entries(DOORS)) {
      if ("guarded" in entry) expect([door, sources.includes(`test("${entry.guarded}`)]).toEqual([door, true]);
    }
  });

  test("sweep reaches every door: each door answers as expected, and none reveals a denied note's content, name or tag", async () => {
    w = await world();
    const command = new Command();
    command.id = "cmd";
    command.name = "A command";
    w.app.commands.commands[command.id] = command;
    const uncallable = Object.entries(DOORS).filter(([, d]) => !d.call).map(([k]) => k);
    expect(uncallable).toEqual([]);
    // Each Express layer records that it ran, so a row proves its own door handled the call.
    const ran = new Set<string>();
    const app = w.handler.api as unknown as { _router: { stack: Layer[] } };
    const layers = doorLayers(app._router.stack);
    for (const [key, layer] of layers) {
      const original = layer.handle;
      const record = (args: unknown[]) => {
        ran.add(key);
        return original(...args);
      };
      // Express tells error middleware apart by arity, so keep it.
      layer.handle = (original.length === 4
        ? (e: unknown, q: unknown, r: unknown, n: unknown) => record([e, q, r, n])
        : (q: unknown, r: unknown, n: unknown) => record([q, r, n]));
    }
    const expressDoors = new Set(layers.map(([key]) => key));
    const missed: string[] = [];
    for (const [door, entry] of Object.entries(DOORS)) {
      ran.clear();
      try {
        expectNoCanary(door, await entry.call(w));
        if (expressDoors.has(door) && !ran.has(door)) throw new Error("its call never reached it");
      } catch (e) {
        missed.push(`${door}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    expect(missed).toEqual([]);
  });
});
