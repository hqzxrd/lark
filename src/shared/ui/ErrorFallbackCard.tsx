import { ArrowCounterClockwise, Check, Copy, House, Warning } from "@phosphor-icons/react";
import { cn } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";

interface ErrorFallbackCardProps {
  title: string;
  message: string;
  details: string;
  copied: boolean;
  fullScreen: boolean;
  onReset: () => void;
  onCopy: () => void;
  onGoHome?: () => void;
}

export function ErrorFallbackCard({
  title,
  message,
  details,
  copied,
  fullScreen,
  onReset,
  onCopy,
  onGoHome,
}: ErrorFallbackCardProps) {
  return (
    <div
      className={cn(
        "flex items-center justify-center bg-[var(--bg)] p-6 text-[var(--text-primary)]",
        fullScreen ? "h-screen w-screen" : "h-full w-full",
      )}
    >
      <div className="w-full max-w-[540px] space-y-4 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 shadow-lg">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 text-[var(--status-danger)]">
            <Warning weight="duotone" className="h-4.5 w-4.5" />
          </div>
          <div className="min-w-0 flex-1 space-y-1">
            <h2 className="text-[14px] font-semibold tracking-tight text-[var(--text-primary)]">{title}</h2>
            <p className="break-words text-[12.5px] text-[var(--text-secondary)] select-text">{message}</p>
          </div>
        </div>

        <pre className="max-h-[200px] overflow-auto rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all text-[var(--text-secondary)] select-text">
          {details}
        </pre>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" size="sm" onClick={onReset}>
            <ArrowCounterClockwise weight="bold" className="h-3.5 w-3.5" />
            Перезагрузить экран
          </Button>
          <Button variant="secondary" size="sm" onClick={onCopy}>
            {copied ? (
              <>
                <Check weight="bold" className="h-3.5 w-3.5 text-[var(--status-ok)]" />
                Скопировано
              </>
            ) : (
              <>
                <Copy weight="duotone" className="h-3.5 w-3.5" />
                Скопировать
              </>
            )}
          </Button>
          {onGoHome && (
            <Button variant="ghost" size="sm" onClick={onGoHome}>
              <House weight="duotone" className="h-3.5 w-3.5" />
              На главную
            </Button>
          )}
          {fullScreen && (
            <Button variant="ghost" size="sm" onClick={() => window.location.reload()}>
              Перезапустить окно
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
