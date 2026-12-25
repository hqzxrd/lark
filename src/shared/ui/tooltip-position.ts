/**
 * Pure geometry helper computing portal tooltip coordinates with viewport clamping and flipping.
 */

export type TooltipSide = "top" | "bottom" | "left" | "right";

export interface TooltipPosition {
  top: number;
  left: number;
}

const VIEWPORT_MARGIN = 8;
const TRIGGER_GAP = 7;

export function computeTooltipPosition(
  triggerRect: DOMRect,
  tipRect: DOMRect,
  side: TooltipSide,
  viewportWidth: number,
  viewportHeight: number,
): TooltipPosition {
  let placement: TooltipSide = side;
  const neededY = tipRect.height + TRIGGER_GAP + VIEWPORT_MARGIN;
  const neededX = tipRect.width + TRIGGER_GAP + VIEWPORT_MARGIN;

  if (placement === "top" && triggerRect.top < neededY) {
    placement = "bottom";
  } else if (placement === "bottom" && viewportHeight - triggerRect.bottom < neededY) {
    placement = "top";
  } else if (placement === "left" && triggerRect.left < neededX) {
    placement = "right";
  } else if (placement === "right" && viewportWidth - triggerRect.right < neededX) {
    placement = "left";
  }

  let top = 0;
  let left = 0;
  switch (placement) {
    case "top":
      top = triggerRect.top - tipRect.height - TRIGGER_GAP;
      left = triggerRect.left + (triggerRect.width - tipRect.width) / 2;
      break;
    case "bottom":
      top = triggerRect.bottom + TRIGGER_GAP;
      left = triggerRect.left + (triggerRect.width - tipRect.width) / 2;
      break;
    case "left":
      top = triggerRect.top + (triggerRect.height - tipRect.height) / 2;
      left = triggerRect.left - tipRect.width - TRIGGER_GAP;
      break;
    case "right":
      top = triggerRect.top + (triggerRect.height - tipRect.height) / 2;
      left = triggerRect.right + TRIGGER_GAP;
      break;
  }

  const maxLeft = Math.max(VIEWPORT_MARGIN, viewportWidth - tipRect.width - VIEWPORT_MARGIN);
  const maxTop = Math.max(VIEWPORT_MARGIN, viewportHeight - tipRect.height - VIEWPORT_MARGIN);
  return {
    left: Math.min(Math.max(left, VIEWPORT_MARGIN), maxLeft),
    top: Math.min(Math.max(top, VIEWPORT_MARGIN), maxTop),
  };
}
