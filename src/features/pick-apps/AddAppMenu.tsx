import { FilePlus, FolderPlus } from "@phosphor-icons/react";
import { useState } from "react";
import { larkApi, pickExecutableFile, pickFolder } from "@/shared/api/tauri";
import { formatError } from "@/shared/i18n";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";
import { Button } from "@/shared/ui/Button";
import { Tooltip } from "@/shared/ui/Tooltip";

interface AddAppMenuProps {
  onAdded: () => void;
  onError: (msg: string) => void;
}

export function AddAppMenu({ onAdded, onError }: AddAppMenuProps) {
  const [busy, setBusy] = useState<"file" | "folder" | null>(null);
  const mountedRef = useIsMountedRef();
  const { run } = useAsyncAction();

  const handlePick = (isFolder: boolean) =>
    run(async () => {
      setBusy(isFolder ? "folder" : "file");
      try {
        const selected = isFolder
          ? await pickFolder("Выбрать папку приложения или игры")
          : await pickExecutableFile("Выбрать .exe");
        if (!selected) return;
        await larkApi.createAppRuleFromPath(selected, isFolder);
        onAdded();
      } catch (err) {
        onError(formatError(err));
      } finally {
        if (mountedRef.current) {
          setBusy(null);
        }
      }
    });

  return (
    <div className="flex items-center gap-1.5">
      <Tooltip content="Добавить .exe файл вручную">
        <Button
          variant="secondary"
          size="sm"
          loading={busy === "file"}
          disabled={busy !== null}
          onClick={() => void handlePick(false)}
        >
          <FilePlus weight="duotone" className="h-3.5 w-3.5" />
          Файл
        </Button>
      </Tooltip>

      <Tooltip content="Добавить папку (все .exe внутри, удобно для игр и обновляемых программ)">
        <Button
          variant="secondary"
          size="sm"
          loading={busy === "folder"}
          disabled={busy !== null}
          onClick={() => void handlePick(true)}
        >
          <FolderPlus weight="duotone" className="h-3.5 w-3.5" />
          Папка
        </Button>
      </Tooltip>
    </div>
  );
}
