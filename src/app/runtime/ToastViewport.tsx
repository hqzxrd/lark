import { cn } from "@/shared/lib/format";
import { useToasts } from "./hooks";

export function ToastViewport() {
  const toasts = useToasts();
  if (toasts.length === 0) return null;
  return (
    <div className="pointer-events-none fixed right-4 bottom-4 z-[70] flex flex-col items-end gap-1.5">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={cn(
            "animate-lark-fade pointer-events-auto max-w-[340px] rounded-lg border px-3 py-2 text-[12px] font-medium shadow-lg",
            toast.tone === "error" &&
              "border-[var(--status-danger)]/35 bg-[var(--surface)] text-[var(--status-danger)]",
            toast.tone === "ok" && "border-[var(--status-ok)]/35 bg-[var(--surface)] text-[var(--status-ok)]",
            toast.tone === "info" && "border-[var(--border-strong)] bg-[var(--surface)] text-[var(--text-primary)]",
          )}
        >
          {toast.message}
        </div>
      ))}
    </div>
  );
}
