import { VaultOperations } from "../vaultOperations";
import { LocalRestApiSettings } from "../types";
import { App, CachedMetadata, TFile } from "../../mocks/obsidian";

const NOTE = "notes/new.md";

function tfile(path: string): TFile {
  const f = new TFile();
  f.path = path;
  f.basename = path.replace(/^.*\//, "").replace(/\.md$/, "");
  return f;
}

/** A vault holding NOTE (or about to, once written), whose metadata Obsidian has not indexed yet. */
function setup(exists = true) {
  const app = new App();
  const note = tfile(NOTE);
  let cache: CachedMetadata | null = null;
  // @ts-ignore: the mock returns TFile | null
  app.vault.getAbstractFileByPath = (p: string) => (p === NOTE && exists ? note : null);
  app.vault.create = async () => {
    exists = true;
    return note;
  };
  app.metadataCache.getFileCache = () => cache;
  // @ts-ignore: the mock FileManager has no renameFile
  app.fileManager.renameFile = async () => undefined;
  app.vault.adapter._exists = false;
  const settings = {
    securityFilterEnabled: true,
    defaultPolicy: "allow",
    globalAllowTag: "#ai-allow",
    globalDenyTag: "#ai-deny",
  } as LocalRestApiSettings;
  // @ts-ignore: the mock App does not match the full interface
  const ops = new VaultOperations(app, settings);
  /** Obsidian indexes the note: the cache entry appears and `changed` fires. */
  const index = (tags: string[] = []) => {
    cache = Object.assign(new CachedMetadata(), { tags: tags.map((tag) => ({ tag })) });
    app.metadataCache._emitChanged(note);
  };
  const listeners = () =>
    ["changed", "resolved"].map((e) => app.metadataCache._listeners.get(e)?.length ?? 0);
  return { app, ops, index, listeners };
}

describe("tag cache wait", () => {
  test("tag cache wait: a read and a MOVE right after a write wait for indexing, then are allowed", async () => {
    const { ops, index } = setup(false);
    await ops.writeFileContent(NOTE, "x");
    setTimeout(() => index(), 200);
    const start = Date.now();
    await expect(ops.readFileContent(NOTE)).resolves.toBeDefined();
    expect(Date.now() - start).toBeGreaterThanOrEqual(150);
    await expect(ops.moveVaultFile(NOTE, "notes/moved.md")).resolves.toBeDefined();
    ops.dispose();
  });

  test("tag cache wait: indexing that reveals the deny tag still denies", async () => {
    const { ops, index } = setup();
    setTimeout(() => index(["#ai-deny"]), 50);
    await expect(ops.readFileContent(NOTE)).rejects.toThrow(/Access denied/);
    ops.dispose();
  });

  test("tag cache wait: a cache that never fills is denied after the bound, without hanging", async () => {
    const { ops } = setup();
    ops.guard.engine.tagCacheWaitMs = 50;
    const start = Date.now();
    await expect(ops.readFileContent(NOTE)).rejects.toThrow(/Access denied/);
    expect(Date.now() - start).toBeGreaterThanOrEqual(45);
    ops.dispose();
  });

  test("tag cache wait: a MOVE to a destination that does not exist is not denied for tags", async () => {
    const { ops, index } = setup();
    index();
    ops.guard.engine.tagCacheWaitMs = 50;
    await expect(ops.moveVaultFile(NOTE, "elsewhere/not-yet.md")).resolves.toBeDefined();
    await expect(ops.writeFileContent("elsewhere/new.md", "x")).resolves.toBeDefined();
  });

  test("tag cache wait: many concurrent waits leave no listeners behind", async () => {
    const { ops, index, listeners } = setup();
    const baseline = listeners();
    ops.guard.engine.tagCacheWaitMs = 1000;
    const reads = Array.from({ length: 25 }, () => ops.readFileContent(NOTE));
    await new Promise((resolve) => setTimeout(resolve, 20));
    index();
    await Promise.all(reads);
    expect(listeners()).toEqual(baseline);

    ops.guard.engine.tagCacheWaitMs = 30;
    const { ops: other, listeners: otherListeners } = setup();
    other.guard.engine.tagCacheWaitMs = 30;
    const otherBaseline = otherListeners();
    await Promise.allSettled(Array.from({ length: 25 }, () => other.readFileContent(NOTE)));
    expect(otherListeners()).toEqual(otherBaseline);
    ops.dispose();
    other.dispose();
  });
});
