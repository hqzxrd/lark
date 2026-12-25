/**
 * React error boundary capturing render crashes with optional reset key and clipboard error report.
 */

import { Component, type ErrorInfo, type ReactNode } from "react";
import { copyToClipboard } from "@/shared/lib/format";
import { ErrorFallbackCard } from "./ErrorFallbackCard";

const COPY_FEEDBACK_RESET_MS = 2_000;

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

function normalizeRenderError(rawError: unknown): Error {
  if (rawError instanceof Error) return rawError;
  const message = typeof rawError === "string" ? rawError : "Неизвестная ошибка рендера";
  return new Error(message);
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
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
    return { error: normalizeRenderError(rawError) };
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
    const ok = await copyToClipboard(this.buildReport());
    if (!ok) return;
    this.setState({ copied: true });
    if (this.copyTimer !== null) window.clearTimeout(this.copyTimer);
    this.copyTimer = window.setTimeout(() => {
      this.setState({ copied: false });
    }, COPY_FEEDBACK_RESET_MS);
  };

  render(): ReactNode {
    const { error, componentStack, copied } = this.state;
    const { children, title = "Ошибка отображения экрана", fullScreen = false, onGoHome } = this.props;

    if (!error) {
      return children;
    }

    const details = this.buildReport() || componentStack || String(error);

    return (
      <ErrorFallbackCard
        title={title}
        message={error.message || error.name || "Произошло необработанное исключение"}
        details={details}
        copied={copied}
        fullScreen={fullScreen}
        onReset={this.reset}
        onCopy={() => void this.handleCopy()}
        onGoHome={
          onGoHome
            ? () => {
                this.reset();
                onGoHome();
              }
            : undefined
        }
      />
    );
  }
}
