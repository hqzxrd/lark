/**
 * Global desktop keyboard shortcuts (`Alt+1..6` navigation, `/` search focus, `Esc` overlay dismiss).
 * Blurs active inputs before switching pages so `onBlur` edits commit cleanly.
 */

import { useEffect } from "react";
import type { PageId } from "@/app/runtime";
import { NAV_ITEMS } from "./nav-items";

function isEditableElementFocused(): boolean {
  const tag = document.activeElement?.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

interface UseAppShortcutsInput {
  setPage: (page: PageId) => void;
  onDismissOverlays: () => void;
}

// Silent desktop keyboard shortcuts (Alt+1..6, / incl. Russian layout, Esc).
export function useAppShortcuts({ setPage, onDismissOverlays }: UseAppShortcutsInput) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onDismissOverlays();
        return;
      }
      if (document.querySelector('[role="dialog"]')) {
        return;
      }
      if (e.altKey && !e.shiftKey && !e.ctrlKey && !e.metaKey && e.key >= "1" && e.key <= "6") {
        const target = NAV_ITEMS[Number(e.key) - 1]?.id;
        if (target) {
          e.preventDefault();
          // Blur any active input so onBlur commits edits before unmounting the tab.
          if (document.activeElement instanceof HTMLElement) {
            document.activeElement.blur();
          }
          onDismissOverlays();
          setPage(target);
        }
        return;
      }
      if (
        !e.shiftKey &&
        !e.ctrlKey &&
        !e.altKey &&
        !e.metaKey &&
        (e.key === "/" || e.code === "Slash") &&
        !isEditableElementFocused()
      ) {
        const searchEl = document.querySelector<HTMLInputElement>("[data-lark-search='true']");
        if (searchEl) {
          e.preventDefault();
          searchEl.focus();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [onDismissOverlays, setPage]);
}
