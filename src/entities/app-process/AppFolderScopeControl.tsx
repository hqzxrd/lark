import { FolderOpen } from "@phosphor-icons/react";
import type { AppFolderScopeInfo, AppTarget } from "@/shared/api/types";
import { cn } from "@/shared/lib/format";
import { Tooltip } from "@/shared/ui/Tooltip";

const MAX_VISIBLE_SIBLING_EXES = 5;

interface AppFolderScopeControlProps {
  target: AppTarget;
  primaryExecutablePath?: string | null;
  killSwitch: boolean;
  busy: boolean;
  folderScope?: AppFolderScopeInfo | null;
  onExpandToFolder?: (folderPath: string) => void;
  onNarrowToFile?: () => void;
}

export function AppFolderScopeControl({
  target,
  primaryExecutablePath,
  killSwitch,
  busy,
  folderScope,
  onExpandToFolder,
  onNarrowToFile,
}: AppFolderScopeControlProps) {
  if (target.kind === "exactPath" && folderScope && onExpandToFolder) {
    const siblingCount = folderScope.siblingExecutables.length;
    const warnHighlight = killSwitch && siblingCount > 0;
    return (
      <Tooltip
        content={
          <div className="space-y-1">
            <div>
              {siblingCount > 0
                ? `Сейчас выбран один .exe. В папке приложения ещё ${siblingCount} .exe — нажмите, чтобы охватить всю папку:`
                : "Сейчас выбран один .exe — нажмите, чтобы охватить всю папку приложения:"}
            </div>
            <div className="break-all font-mono text-[10.5px] opacity-80">{folderScope.folderPath}</div>
            {siblingCount > 0 && (
              <div className="font-mono text-[10.5px] opacity-75">
                {folderScope.siblingExecutables.slice(0, MAX_VISIBLE_SIBLING_EXES).join(", ")}
                {siblingCount > MAX_VISIBLE_SIBLING_EXES ? ` +${siblingCount - MAX_VISIBLE_SIBLING_EXES}` : ""}
              </div>
            )}
          </div>
        }
      >
        <button
          type="button"
          disabled={busy}
          onClick={() => onExpandToFolder(folderScope.folderPath)}
          className={cn(
            "inline-flex h-[24px] items-center gap-1 rounded-md border px-1.5 text-[10.5px] font-medium leading-none transition-colors cursor-pointer",
            "disabled:opacity-45 disabled:pointer-events-none",
            warnHighlight
              ? "border-[var(--status-warn)]/45 bg-[var(--status-warn)]/12 text-[var(--status-warn)] hover:bg-[var(--status-warn)]/20"
              : "border-transparent bg-transparent text-[var(--text-secondary)] opacity-75 hover:border-[var(--border)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] hover:opacity-100",
          )}
        >
          <FolderOpen weight="duotone" className="h-3 w-3 shrink-0" />
          <span>{warnHighlight ? `+${siblingCount} .exe` : "Папка"}</span>
        </button>
      </Tooltip>
    );
  }

  if (target.kind === "pathPrefix" && primaryExecutablePath && onNarrowToFile) {
    return (
      <Tooltip
        content={
          <div className="space-y-1">
            <div>Охвачена вся папка приложения (включая дочерние .exe). Нажмите, чтобы сузить до одного файла:</div>
            <div className="break-all font-mono text-[10.5px] opacity-80">{primaryExecutablePath}</div>
          </div>
        }
      >
        <button
          type="button"
          disabled={busy}
          onClick={onNarrowToFile}
          className={cn(
            "inline-flex h-[24px] items-center gap-1 rounded-md border px-1.5 text-[10.5px] font-medium leading-none transition-colors cursor-pointer",
            "disabled:opacity-45 disabled:pointer-events-none",
            "border-[var(--accent)]/35 bg-[var(--accent)]/10 text-[var(--accent)] hover:bg-[var(--accent)]/18",
          )}
        >
          <FolderOpen weight="duotone" className="h-3 w-3 shrink-0" />
          <span>Папка</span>
        </button>
      </Tooltip>
    );
  }

  return null;
}
