import { ClipboardText, FileArrowUp } from "@phosphor-icons/react";
import { cn } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { Modal } from "@/shared/ui/Modal";
import { useImportProfileForm } from "./useImportProfileForm";

interface ImportProfileModalProps {
  open: boolean;
  onClose: () => void;
  onImported: (count: number) => void;
}

export function ImportProfileModal({ open, onClose, onImported }: ImportProfileModalProps) {
  const form = useImportProfileForm({ open, onClose, onImported });

  return (
    <Modal
      open={open}
      onClose={form.resetAndClose}
      title="Импорт профиля"
      subtitle="URI · vpn:// · .conf · YAML"
      footer={
        <>
          <Button variant="ghost" disabled={form.submitting} onClick={form.resetAndClose}>
            Отмена
          </Button>
          <Button
            variant="primary"
            disabled={!form.input.trim()}
            loading={form.submitting}
            onClick={() => void form.handleSubmit()}
          >
            Импортировать
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Button variant="secondary" size="xs" disabled={form.submitting} onClick={() => void form.handleLoadFile()}>
              <FileArrowUp weight="duotone" className="h-3.5 w-3.5" />
              Файл .conf / .yaml
            </Button>
            <Button
              variant="ghost"
              size="xs"
              disabled={form.submitting}
              onClick={() => void form.handlePasteClipboard()}
            >
              <ClipboardText weight="duotone" className="h-3.5 w-3.5" />
              Вставить
            </Button>
          </div>
          {form.fileName && (
            <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">{form.fileName}</span>
          )}
        </div>

        {/* biome-ignore lint/a11y/noStaticElementInteractions: drag-and-drop dropzone around textarea */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            form.setDragging(true);
          }}
          onDragLeave={(e) => {
            const related = e.relatedTarget;
            if (!(related instanceof Node) || !e.currentTarget.contains(related)) {
              form.setDragging(false);
            }
          }}
          onDrop={(e) => void form.handleDrop(e)}
          className={cn(
            "rounded-xl border transition-colors",
            form.dragging
              ? "border-[var(--accent)] bg-[var(--accent-soft)]"
              : "border-[var(--border)] bg-[var(--surface-subtle)]",
          )}
        >
          <textarea
            value={form.input}
            disabled={form.submitting}
            onChange={(e) => {
              form.setInput(e.target.value);
              if (form.error) form.setError(null);
            }}
            rows={9}
            spellCheck={false}
            placeholder="vless://... · hy2://... · vpn://... · WireGuard/AWG .conf · YAML"
            className="w-full resize-none bg-transparent p-3 font-mono text-[12px] leading-relaxed text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none select-text disabled:opacity-55"
          />
        </div>

        {form.error && (
          <div className="rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 px-3 py-2 text-[12px] text-[var(--status-danger)]">
            {form.error}
          </div>
        )}
      </div>
    </Modal>
  );
}
