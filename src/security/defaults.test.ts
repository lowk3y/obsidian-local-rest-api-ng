import fs from "fs";
import path from "path";

// The integration tests load constants.ts outside Obsidian. Anything it imports
// at runtime must load there too, so the fork's defaults stay import-free.
describe("constants load outside obsidian", () => {
  const read = (rel: string) => fs.readFileSync(path.join(__dirname, "..", rel), "utf8");

  test("security/defaults.ts has no imports", () => {
    expect(read("security/defaults.ts")).not.toMatch(/^\s*import\s/m);
  });

  test("constants.ts takes fork code only from security/defaults", () => {
    const forkImports = read("constants.ts").match(/from\s+"\.\/(security|filters|audit)\/[^"]+"/g) ?? [];
    expect(forkImports).toEqual(['from "./security/defaults"']);
  });
});
