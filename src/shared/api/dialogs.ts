import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { isTauriRuntime } from "./runtime";

export const MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024;
export const IMPORT_FILE_SIZE_ERROR = "Файл слишком большой (максимум 5 МБ)";

function normalizeDialogSelection(selected: string | string[] | null): string | null {
  if (typeof selected === "string") return selected;
  if (Array.isArray(selected)) return selected[0] ?? null;
  return null;
}

export async function pickExecutableFile(title = "Выбрать приложение"): Promise<string | null> {
  if (!isTauriRuntime()) {
    const manual = window.prompt("Путь к .exe (preview):", "C:\\Program Files\\App\\app.exe");
    return manual?.trim() || null;
  }
  const selected = await openDialog({
    title,
    multiple: false,
    directory: false,
    filters: [{ name: "Программы", extensions: ["exe"] }],
  });
  return normalizeDialogSelection(selected);
}

export async function pickFolder(title = "Выбрать папку"): Promise<string | null> {
  if (!isTauriRuntime()) {
    const manual = window.prompt("Путь к папке (preview):", "C:\\Games\\MyGame");
    return manual?.trim() || null;
  }
  const selected = await openDialog({
    title,
    multiple: false,
    directory: true,
  });
  return normalizeDialogSelection(selected);
}

export function pickImportFileContent(): Promise<{
  name: string;
  content: string;
} | null> {
  return new Promise((resolve, reject) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".conf,.yaml,.yml,.txt";
    input.style.display = "none";

    let settled = false;
    const finishResolve = (val: { name: string; content: string } | null) => {
      if (settled) return;
      settled = true;
      input.remove();
      resolve(val);
    };
    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      input.remove();
      reject(err);
    };

    input.addEventListener("change", async () => {
      const file = input.files?.[0];
      if (!file) {
        finishResolve(null);
        return;
      }
      if (file.size > MAX_IMPORT_FILE_BYTES) {
        finishReject(new Error(IMPORT_FILE_SIZE_ERROR));
        return;
      }
      try {
        const content = await file.text();
        finishResolve({ name: file.name, content });
      } catch (err) {
        finishReject(err);
      }
    });

    input.addEventListener("cancel", () => {
      finishResolve(null);
    });

    try {
      document.body.appendChild(input);
      input.click();
    } catch (err) {
      finishReject(err);
    }
  });
}
