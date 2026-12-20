last_upstream_tag: 5.6.0

# Keeping the fork in sync with upstream

Upstream is [coddingtonbear/obsidian-local-rest-api](https://github.com/coddingtonbear/obsidian-local-rest-api). Merge one release tag at a time.

## Steps

1. Fetch the new tags:

   ```
   git remote add upstream https://github.com/coddingtonbear/obsidian-local-rest-api.git  # once
   git fetch upstream --tags
   ```

2. Merge the tag on a branch:

   ```
   git switch -c sync/X.Y.Z main
   git merge X.Y.Z
   ```

   Conflicts are usually in the lines the fork added to upstream files. Search for `guard` and `NG fork` to find them. Keep the plugin id `local-rest-api-ng` in `manifest.json` and `src/publicApi.ts`.

3. Run the unit tests, the type check and a build:

   ```
   node_modules/.bin/jest -t '^(?!.*getReportedValidityDays returns null when the material does not parse).*$'
   node_modules/.bin/tsc -noEmit -skipLibCheck
   node esbuild.config.mjs production
   ```

4. If upstream added a route, middleware, MCP tool, resource, prompt or event, `src/security/doors.test.ts` fails with "door table complete". Classify the new door in its table:

   - `guarded`, naming the test that proves it. A door that reads or writes vault files should get its access through `VaultOperations`, which checks the guard.
   - `exempt`, with the reason, for a door that never touches a note (status, certificate, OpenAPI document).

   Give the row a `call` as well. "sweep reaches every door" calls each door and fails if any response or event shows a denied note's content, name or tag.

5. If upstream added a way for other plugins to register something, make it call `guard.assertExtensionsAllowed()` and add it to "extension switch at every entry point".

6. Update `last_upstream_tag` at the top of this file.

## Excluded upstream tests

- `getReportedValidityDays › returns null when the material does not parse`. Its result depends on the current date against a fixture certificate, and it fails with or without this fork's changes.
