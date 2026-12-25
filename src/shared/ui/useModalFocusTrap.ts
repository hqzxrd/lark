/**
 * Keyboard focus trap hook for accessible modals: cycles Tab focus, handles Escape, and restores trigger focus.
 */

import { type RefObject, useEffect } from "react";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function handleTabTrap(e: KeyboardEvent, dialog: HTMLDivElement): void {
  const focusables = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.offsetParent !== null,
  );
  if (focusables.length === 0) {
    e.preventDefault();
    return;
  }

  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const outsideDialog = !dialog.contains(document.activeElement);

  if (e.shiftKey && (document.activeElement === first || outsideDialog)) {
    e.preventDefault();
    last.focus();
    return;
  }
  if (!e.shiftKey && (document.activeElement === last || outsideDialog)) {
    e.preventDefault();
    first.focus();
  }
}

export function useModalFocusTrap(
  open: boolean,
  dialogRef: RefObject<HTMLDivElement | null>,
  onCloseRef: RefObject<() => void>,
): void {
  useEffect(() => {
    if (!open) return;
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const dialog = dialogRef.current;
    if (dialog) {
      const firstInput = dialog.querySelector<HTMLElement>("textarea:not([disabled]), input:not([disabled])");
      const firstFocusable = firstInput ?? dialog.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
      (firstFocusable ?? dialog).focus();
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        // Dismiss any active tooltip inside the modal before closing the modal itself.
        if (document.querySelector('[role="tooltip"]')) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        onCloseRef.current();
        return;
      }

      if (e.key === "Tab" && dialogRef.current) {
        handleTabTrap(e, dialogRef.current);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      if (prevFocus?.isConnected) {
        prevFocus.focus();
      }
    };
  }, [open, dialogRef, onCloseRef]);
}
