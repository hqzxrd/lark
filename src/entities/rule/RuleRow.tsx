import { ChatText, Trash } from "@phosphor-icons/react";
import type { NetworkRule, RuleAction } from "@/shared/api/types";
import {
  cn,
  formatRuleAction,
  formatRuleMatchType,
} from "@/shared/lib/format";
import { Badge, type BadgeTone } from "@/shared/ui/Badge";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";

interface RuleRowProps {
  rule: NetworkRule;
  busy?: boolean;
  onToggle: (rule: NetworkRule, enabled: boolean) => void;
  onCycleAction: (rule: NetworkRule, action: RuleAction) => void;
  onDelete: (ruleId: string) => void;
}

const ACTION_ORDER: RuleAction[] = ["direct", "proxy", "block"];

const ACTION_TONE: Record<RuleAction, BadgeTone> = {
  direct: "neutral",
  proxy: "accent",
  block: "danger",
};

export function RuleRow({
  rule,
  busy = false,
  onToggle,
  onCycleAction,
  onDelete,
}: RuleRowProps) {
  const currentIdx = ACTION_ORDER.indexOf(rule.action);
  const nextAction =
    ACTION_ORDER[((currentIdx >= 0 ? currentIdx : 0) + 1) % ACTION_ORDER.length];

  return (
    <div
      className={cn(
        "group flex items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 transition-colors hover:border-[var(--border-strong)]",
        (!rule.enabled || busy) && "opacity-55"
      )}
    >
      <div className="flex min-w-0 items-center gap-2.5">
        <Switch
          checked={rule.enabled}
          disabled={busy}
          onChange={(enabled) => onToggle(rule, enabled)}
          size="sm"
          tone="accent"
          ariaLabel={`Включить правило ${rule.value}`}
        />

        <Badge tone="neutral" mono className="w-[62px] justify-center">
          {formatRuleMatchType(rule.matchType)}
        </Badge>

        <span className="truncate font-mono text-[12.5px] text-[var(--text-primary)]">
          {rule.value}
        </span>

        {rule.comment && (
          <Tooltip content={rule.comment}>
            <ChatText
              weight="duotone"
              className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
            />
          </Tooltip>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <Tooltip content={`Нажмите, чтобы переключить на ${formatRuleAction(nextAction)}`}>
          <button
            type="button"
            disabled={busy}
            onClick={() => onCycleAction(rule, nextAction)}
            className="cursor-pointer transition-opacity hover:opacity-85 disabled:pointer-events-none"
          >
            <Badge tone={ACTION_TONE[rule.action] ?? "neutral"} mono className="min-w-[54px] justify-center">
              {formatRuleAction(rule.action)}
            </Badge>
          </button>
        </Tooltip>

        <Tooltip content="Удалить правило">
          <button
            type="button"
            disabled={busy}
            onClick={() => onDelete(rule.id)}
            aria-label="Удалить правило"
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-muted)] opacity-0 transition-all group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[#EF4444]/10 hover:text-[#EF4444] cursor-pointer disabled:pointer-events-none"
          >
            <Trash weight="duotone" className="h-4 w-4" />
          </button>
        </Tooltip>
      </div>
    </div>
  );
}
