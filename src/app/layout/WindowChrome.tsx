/**
 * Custom titlebar controls and frameless top-edge resize hit-strips for Windows 11.
 */

import { CopySimple, Minus, Square, X } from "@phosphor-icons/react";
import type { ResizeEdgeDir } from "./useWindowChrome";

interface WindowResizeHandlesProps {
  isMaximized: boolean;
  onResizeEdge: (dir: ResizeEdgeDir) => void;
}

export function WindowResizeHandles({ isMaximized, onResizeEdge }: WindowResizeHandlesProps) {
  if (isMaximized) return null;

  return (
    <>
      {/* Windows 11 top-edge & top-corner resize hit-strips (disabled when maximized) */}
      <div
        aria-hidden="true"
        onMouseDown={(e) => {
          if (e.button === 0) onResizeEdge("NorthWest");
        }}
        className="fixed top-0 left-0 z-40 h-[6px] w-[6px] cursor-nw-resize"
      />
      <div
        aria-hidden="true"
        onMouseDown={(e) => {
          if (e.button === 0) onResizeEdge("North");
        }}
        className="fixed top-0 right-[6px] left-[6px] z-40 h-[4px] cursor-n-resize"
      />
      <div
        aria-hidden="true"
        onMouseDown={(e) => {
          if (e.button === 0) onResizeEdge("NorthEast");
        }}
        className="fixed top-0 right-0 z-40 h-[6px] w-[6px] cursor-ne-resize"
      />
    </>
  );
}

interface WindowTitlebarProps {
  isMaximized: boolean;
  onMinimize: () => void;
  onToggleMaximize: () => void;
  onClose: () => void;
}

export function WindowTitlebar({ isMaximized, onMinimize, onToggleMaximize, onClose }: WindowTitlebarProps) {
  return (
    <header data-tauri-drag-region className="flex h-9 shrink-0 items-stretch justify-end select-none">
      <div className="lark-win-controls flex items-stretch text-[var(--text-muted)] transition-opacity">
        <button
          type="button"
          onClick={onMinimize}
          aria-label="Свернуть"
          className="flex h-9 w-11 items-center justify-center transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
        >
          <Minus weight="bold" className="h-3 w-3" />
        </button>
        <button
          type="button"
          onClick={onToggleMaximize}
          aria-label={isMaximized ? "Восстановить" : "Развернуть"}
          className="flex h-9 w-11 items-center justify-center transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
        >
          {isMaximized ? (
            <CopySimple weight="regular" className="h-3 w-3" />
          ) : (
            <Square weight="regular" className="h-2.5 w-2.5" />
          )}
        </button>
        <button
          type="button"
          onClick={onClose}
          aria-label="Закрыть"
          className="flex h-9 w-11 items-center justify-center transition-colors hover:bg-[var(--accent)] hover:text-[var(--accent-fg)] cursor-pointer"
        >
          <X weight="bold" className="h-3 w-3" />
        </button>
      </div>
    </header>
  );
}
