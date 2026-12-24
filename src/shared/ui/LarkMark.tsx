import { cn } from "@/shared/lib/format";

interface LarkMarkProps {
  className?: string;
  framed?: boolean;
  accentFeather?: boolean;
  lifted?: boolean;
}

export function LarkMark({
  className,
  framed = false,
  accentFeather = false,
  lifted = false,
}: LarkMarkProps) {
  const svg = (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="28 22 74 78"
      className={framed ? "h-[70%] w-[70%]" : (className ?? "h-5 w-5")}
      aria-hidden="true"
    >
      <path
        d="M 34 26 L 48 34 L 48 80 L 98 48 L 88 72 L 48 96 L 34 96 Z"
        fill="currentColor"
      />
      <path
        d="M 54 64 L 94 34 L 86 52 L 54 72 Z"
        fill={accentFeather ? "var(--accent)" : "currentColor"}
        fillOpacity={accentFeather ? 1 : 0.48}
        style={{
          transform: lifted ? "translate(2px, -2px)" : "translate(0px, 0px)",
          transition: "transform 240ms cubic-bezier(0.22, 1, 0.36, 1)",
        }}
      />
    </svg>
  );

  if (framed) {
    return (
      <span
        className={cn(
          "inline-flex items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface)] text-[var(--text-primary)] shadow-xs",
          className ?? "h-7 w-7"
        )}
      >
        {svg}
      </span>
    );
  }

  return svg;
}
