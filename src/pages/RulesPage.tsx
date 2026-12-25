import { optionalModules } from "@modules/optional";
import { ArrowRight, CircleNotch, GitBranch, GlobeSimple } from "@phosphor-icons/react";
import { useMemo } from "react";
import { RuleRow } from "@/entities/rule/RuleRow";
import { AddRuleBar } from "@/features/rules-editor/AddRuleBar";
import { Badge } from "@/shared/ui/Badge";
import { EmptyState } from "@/shared/ui/EmptyState";
import { SearchInput } from "@/shared/ui/SearchInput";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";
import { useRulesManager } from "./rules/useRulesManager";

export function RulesPage() {
  const manager = useRulesManager();

  const rulesSections = useMemo(() => optionalModules.filter((m) => Boolean(m.RulesSection)), []);

  const emptyTitle = manager.networkRules.length === 0 ? "Нет пользовательских правил" : "Совпадений не найдено";

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">Правила</h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {manager.networkRules.length}
          </span>
          {(manager.busyIds.size > 0 || manager.ruDirectBusy || manager.applyingChanges) && (
            <span className="animate-lark-fade inline-flex items-center gap-1 rounded-md border border-[var(--status-warn)]/25 bg-[var(--status-warn)]/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-warn)]">
              <CircleNotch weight="bold" className="h-3 w-3 animate-spin" />
              Применение…
            </span>
          )}
        </div>

        {manager.networkRules.length > 5 && (
          <SearchInput
            value={manager.query}
            onChange={manager.setQuery}
            placeholder="Фильтр правил…"
            className="w-[220px]"
            inputClassName="h-7.5 pr-2.5 text-[12px] select-text"
          />
        )}
      </div>

      <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5">
        <Tooltip content="Домены .ru, .рф, .su, geosite:category-ru и geoip:RU направляются напрямую с домашнего IP (кроме приложений с Kill-Switch)">
          <div className="flex items-center gap-2.5">
            <GlobeSimple weight="duotone" className="h-4 w-4 text-[var(--text-secondary)]" />
            <span className="inline-flex items-center gap-1 text-[13px] font-medium text-[var(--text-primary)]">
              <span>RU</span>
              <ArrowRight weight="bold" className="h-3 w-3 opacity-70" />
              <span>Direct</span>
            </span>
            <Badge tone="neutral" mono>
              .ru · .рф · geoip:RU
            </Badge>
          </div>
        </Tooltip>

        <Switch
          checked={manager.settings.ruDirect}
          disabled={manager.ruDirectBusy}
          onChange={(ruDirect) => void manager.handleToggleRuDirect(ruDirect)}
          size="md"
          tone="accent"
          ariaLabel="Включить RU Direct"
        />
      </div>

      <AddRuleBar onAdd={manager.handleAdd} />

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto pr-0.5 pb-2">
        <div className="space-y-1.5">
          {manager.filtered.length === 0 ? (
            <EmptyState icon={<GitBranch weight="duotone" className="h-5 w-5" />} title={emptyTitle} />
          ) : (
            manager.filtered.map((rule) => (
              <RuleRow
                key={rule.id}
                rule={rule}
                busy={manager.busyIds.has(rule.id)}
                onToggle={manager.handleToggle}
                onCycleAction={manager.handleCycleAction}
                onDelete={manager.handleDelete}
              />
            ))
          )}
        </div>

        {rulesSections.length > 0 && (
          <div className="space-y-3 pt-1">
            {rulesSections.map((mod) => (mod.RulesSection ? <mod.RulesSection key={mod.id} /> : null))}
          </div>
        )}
      </div>
    </div>
  );
}
