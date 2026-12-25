import {
  AppWindow,
  GitBranch,
  HardDrives,
  type Icon as PhosphorIcon,
  Pulse,
  SlidersHorizontal,
  SquaresFour,
} from "@phosphor-icons/react";
import type { PageId } from "@/app/runtime";

export interface NavItemConfig {
  id: PageId;
  label: string;
  icon: PhosphorIcon;
}

export const NAV_ITEMS: ReadonlyArray<NavItemConfig> = [
  { id: "dashboard", label: "Главная", icon: SquaresFour },
  { id: "apps", label: "Приложения", icon: AppWindow },
  { id: "servers", label: "Серверы", icon: HardDrives },
  { id: "rules", label: "Правила", icon: GitBranch },
  { id: "connections", label: "Соединения", icon: Pulse },
  { id: "settings", label: "Настройки", icon: SlidersHorizontal },
];

export function getNavLabel(page: PageId): string {
  return NAV_ITEMS.find((item) => item.id === page)?.label ?? "Lark";
}
