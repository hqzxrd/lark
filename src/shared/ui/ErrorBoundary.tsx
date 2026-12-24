import { Component, type ErrorInfo, type ReactNode } from "react";
import {
  ArrowCounterClockwise,
  Check,
  Copy,
  House,
  Warning,
} from "@phosphor-icons/react";
import { cn } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";

interface ErrorBoundaryProps {
  children: ReactNode;
  resetKey?: string | number;
  title?: string;
  fullScreen?: boolean;
  onGoHome?: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
  componentStack: string | null;
  copied: boolean;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  private copyTimer: number | null = null;

  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      error: null,
      componentStack: null,
      copied: false,
    };
  }

  static getDerivedStateFromError(rawError: unknown): Partial<ErrorBoundaryState> {
    const error =
      rawError instanceof Error
        ? rawError
        : new Error(typeof rawError === "string" ? rawError : "Неизвестная ошибка рендера");
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    this.setState({
      componentStack: info.componentStack ?? null,
    });
    console.error("[Lark ErrorBoundary]", error, info.componentStack);
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.error && prevProps.resetKey !== this.props.resetKey) {
      this.reset();
    }
  }

  componentWillUnmount(): void {
    if (this.copyTimer !== null) {
      window.clearTimeout(this.copyTimer);
      this.copyTimer = null;
    }
  }

  private reset = (): void => {
    this.setState({
      error: null,
      componentStack: null,
      copied: false,
    });
  };

  private buildReport(): string {
    const { error, componentStack } = this.state;
    const lines: string[] = [];
    if (error) {
      lines.push(`${error.name || "Error"}: ${error.message || "(no message)"}`);
      if (error.stack) {
        lines.push("", "Stack:", error.stack);
      }
    }
    if (componentStack) {
      lines.push("", "Component Stack:", componentStack.trim());
    }
    return lines.join("\n");
  }

  private handleCopy = async (): Promise<void> => {
    const report = this.buildReport();
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(report);
      } else {
        const ta = document.createElement("textarea");
        ta.value = report;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      this.setState({ copied: true });
      if (this.copyTimer !== null) window.clearTimeout(this.copyTimer);
      this.copyTimer = window.setTimeout(() => {
        this.setState({ copied: false });
      }, 2000);
    } catch {
      // Ignore clipboard failures in restricted environments
    }
  };

  render(): ReactNode {
    const { error, componentStack, copied } = this.state;
    const { children, title = "Ошибка отображения экрана", fullScreen = false, onGoHome } =
      this.props;

    if (!error) {
      return children;
    }

    const details = this.buildReport();

    return (
      <div
        className={cn(
          "flex items-center justify-center bg-[var(--bg)] p-6 text-[var(--text-primary)]",
          fullScreen ? "h-screen w-screen" : "h-full w-full"
        )}
      >
        <div className="w-full max-w-[540px] space-y-4 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 shadow-lg">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 text-[var(--status-danger)]">
              <Warning weight="duotone" className="h-4.5 w-4.5" />
            </div>
            <div className="min-w-0 flex-1 space-y-1">
              <h2 className="text-[14px] font-semibold tracking-tight text-[var(--text-primary)]">
                {title}
              </h2>
              <p className="break-words text-[12.5px] text-[var(--text-secondary)] select-text">
                {error.message || error.name || "Произошло необработанное исключение"}
              </p>
            </div>
          </div>

          <pre className="max-h-[200px] overflow-auto rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all text-[var(--text-secondary)] select-text">
            {details || componentStack || String(error)}
          </pre>

          <div className="flex flex-wrap items-center gap-2">
            <Button variant="primary" size="sm" onClick={this.reset}>
              <ArrowCounterClockwise weight="bold" className="h-3.5 w-3.5" />
              Перезагрузить экран
            </Button>

            <Button
              variant="secondary"
              size="sm"
              onClick={() => void this.handleCopy()}
            >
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
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  this.reset();
                  onGoHome();
                }}
              >
                <House weight="duotone" className="h-3.5 w-3.5" />
                На главную
              </Button>
            )}

            {fullScreen && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => window.location.reload()}
              >
                Перезапустить окно
              </Button>
            )}
          </div>
        </div>
      </div>
    );
  }
}
