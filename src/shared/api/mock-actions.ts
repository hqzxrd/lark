import type { AppFolderScopeInfo, AppRule } from "./types";

function normalizeFolder(raw: string): string {
  return raw.trim().replace(/\//g, "\\").replace(/\\+$/, "");
}

export function buildMockRuleFromPath(path: string, isFolder: boolean): AppRule {
  const parts = path.split(/[\\/]/).filter(Boolean);
  const leaf = parts[parts.length - 1] ?? path;
  return {
    id: `app-${Date.now()}`,
    displayName: leaf.replace(/\.exe$/i, ""),
    target: isFolder ? { kind: "pathPrefix", prefix: path } : { kind: "exactPath", path },
    enabled: true,
    killSwitch: false,
    killSwitchPersistent: false,
    tcpOnly: false,
    pinned: true,
    iconDataUrl: null,
  };
}

export function computeMockFolderScopes(rules: AppRule[]): AppFolderScopeInfo[] {
  const out: AppFolderScopeInfo[] = [];
  for (const rule of rules) {
    if (rule.target.kind !== "exactPath") continue;
    const idx = rule.target.path.lastIndexOf("\\");
    if (idx <= 2) continue;
    out.push({
      appId: rule.id,
      folderPath: rule.target.path.slice(0, idx),
      totalExecutables: 2,
      siblingExecutables: ["helper.exe"],
    });
  }
  return out;
}

export function mergeMockAppRuleIntoFolder(rules: AppRule[], appId: string, folderPath: string): AppRule[] {
  const normFolder = normalizeFolder(folderPath);
  const lowerPrefix = `${normFolder.toLowerCase()}\\`;
  const primary = rules.find((r) => r.id === appId);
  if (!primary) return rules;

  const updatedPrimary: AppRule = {
    ...primary,
    target: { kind: "pathPrefix", prefix: normFolder },
  };
  return rules
    .filter((r) => {
      if (r.id === appId) return true;
      if (r.target.kind === "exactPath" && r.target.path.replace(/\//g, "\\").toLowerCase().startsWith(lowerPrefix)) {
        updatedPrimary.enabled = updatedPrimary.enabled || r.enabled;
        updatedPrimary.killSwitch = updatedPrimary.killSwitch || r.killSwitch;
        updatedPrimary.killSwitchPersistent = updatedPrimary.killSwitchPersistent || r.killSwitchPersistent;
        updatedPrimary.tcpOnly = updatedPrimary.tcpOnly || r.tcpOnly;
        return false;
      }
      return true;
    })
    .map((r) => (r.id === appId ? updatedPrimary : r));
}
