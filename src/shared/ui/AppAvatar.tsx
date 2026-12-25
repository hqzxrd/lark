import { useState } from "react";
import { cn, getInitials } from "@/shared/lib/format";

interface AppAvatarProps {
  name: string;
  src?: string | null;
  sizeClass?: string;
  imgClassName?: string;
  textClassName?: string;
  className?: string;
}

export function AppAvatar({
  name,
  src,
  sizeClass = "h-8 w-8 rounded-lg",
  imgClassName = "h-5 w-5",
  textClassName = "text-[11px]",
  className,
}: AppAvatarProps) {
  const [failedSrc, setFailedSrc] = useState<string | null>(null);
  const showImage = Boolean(src && src !== failedSrc);

  return (
    <div
      className={cn(
        "flex shrink-0 items-center justify-center overflow-hidden border border-[var(--border)] bg-[var(--surface-subtle)]",
        sizeClass,
        className,
      )}
    >
      {showImage ? (
        <img
          src={src ?? undefined}
          alt=""
          className={cn("object-contain", imgClassName)}
          onError={() => setFailedSrc(src ?? null)}
        />
      ) : (
        <span className={cn("font-mono font-medium text-[var(--text-secondary)]", textClassName)}>
          {getInitials(name)}
        </span>
      )}
    </div>
  );
}
