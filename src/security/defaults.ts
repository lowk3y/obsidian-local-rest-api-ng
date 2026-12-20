// No imports on purpose: constants.ts reads these defaults, and the integration
// tests load constants.ts outside Obsidian, where the "obsidian" module does not exist.
export const SECURITY_FILTER_DEFAULTS: {
  securityFilterEnabled: boolean;
  defaultPolicy: "allow" | "deny";
  readOnlyMode: boolean;
  globalAllowTag: string;
  globalDenyTag: string;
  allowUnfilteredExtensions: boolean;
  allowCommands: boolean;
} = {
  securityFilterEnabled: true,
  defaultPolicy: "deny",
  readOnlyMode: false,
  globalAllowTag: "#ai-allow",
  globalDenyTag: "#ai-deny",
  allowUnfilteredExtensions: false,
  allowCommands: false,
};
