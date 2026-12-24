import { useRef, useState, type DragEvent } from "react";
import { ClipboardText, FileArrowUp } from "@phosphor-icons/react";
import { larkApi, pickImportFileContent } from "@/shared/api/tauri";
import { cn, formatError } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { Modal } from "@/shared/ui/Modal";

interface ImportProfileModalProps {
  open: boolean;
  onClose: () => void;
  onImported: (count: number) => void;
}

const MAX_DROP_FILE_BYTES = 5 * 1024 * 1024;

export function ImportProfileModal({
  open,
  onClose,
  onImported,
}: ImportProfileModalProps) {
  const [input, setInput] = useState("");
  const [fileName, setFileName] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const openRef = useRef(open);
  openRef.current = open;

  const clearAndClose = () => {
    setInput("");
    setFileName(null);
    setError(null);
    setDragging(false);
    onClose();
  };

  const resetAndClose = () => {
    if (submitting) return;
    clearAndClose();
  };

  const handleLoadFile = async () => {
    if (submitting) return;
    try {
      const picked = await pickImportFileContent();
      if (!picked || !openRef.current) return;
      setInput(picked.content);
      setFileName(picked.name);
      setError(null);
    } catch (err) {
      if (openRef.current) setError(formatError(err));
    }
  };

  const handlePasteClipboard = async () => {
    if (submitting) return;
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setInput(text);
        setFileName(null);
        setError(null);
      }
    } catch {
      // Clipboard read may be unavailable in some contexts
    }
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    if (submitting) return;
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    if (file.size > MAX_DROP_FILE_BYTES) {
      setError("Файл слишком большой (максимум 5 МБ)");
      return;
    }
    try {
      const text = await file.text();
      setInput(text);
      setFileName(file.name);
      setError(null);
    } catch (err) {
      setError(formatError(err));
    }
  };

  const handleSubmit = async () => {
    if (submitting || !input.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const imported = await larkApi.importProfiles(input);
      if (imported.length === 0) {
        setError("Не найдено ни одного профиля");
        return;
      }
      clearAndClose();
      onImported(imported.length);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={resetAndClose}
      title="Импорт профиля"
      subtitle="URI · vpn:// · .conf · YAML"
      footer={
        <>
          <Button variant="ghost" disabled={submitting} onClick={resetAndClose}>
            Отмена
          </Button>
          <Button
            variant="primary"
            disabled={!input.trim()}
            loading={submitting}
            onClick={() => void handleSubmit()}
          >
            Импортировать
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Button variant="secondary" size="xs" disabled={submitting} onClick={handleLoadFile}>
              <FileArrowUp weight="duotone" className="h-3.5 w-3.5" />
              Файл .conf / .yaml
            </Button>
            <Button variant="ghost" size="xs" disabled={submitting} onClick={handlePasteClipboard}>
              <ClipboardText weight="duotone" className="h-3.5 w-3.5" />
              Вставить
            </Button>
          </div>
          {fileName && (
            <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
              {fileName}
            </span>
          )}
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
              setDragging(false);
            }
          }}
          onDrop={handleDrop}
          className={cn(
            "rounded-xl border transition-colors",
            dragging
              ? "border-[var(--accent)] bg-[var(--accent-soft)]"
              : "border-[var(--border)] bg-[var(--surface-subtle)]"
          )}
        >
          <textarea
            value={input}
            disabled={submitting}
            onChange={(e) => {
              setInput(e.target.value);
              if (error) setError(null);
            }}
            rows={9}
            spellCheck={false}
            placeholder="vless://... · hy2://... · vpn://... · WireGuard/AWG .conf · YAML"
            className="w-full resize-none bg-transparent p-3 font-mono text-[12px] leading-relaxed text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none select-text disabled:opacity-55"
          />
        </div>

        {error && (
          <div className="rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 px-3 py-2 text-[12px] text-[var(--status-danger)]">
            {error}
          </div>
        )}
      </div>
    </Modal>
  );
}
