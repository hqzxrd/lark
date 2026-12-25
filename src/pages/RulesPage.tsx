import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  CircleNotch,
  GitBranch,
  GlobeSimple,
  MagnifyingGlass,
} from "@phosphor-icons/react";
import { optionalModules } from "@modules/optional";
import { useApp } from "@/app/providers";
import { RuleRow } from "@/entities/rule/RuleRow";
import { AddRuleBar } from "@/features/rules-editor/AddRuleBar";
import { larkApi } from "@/shared/api/tauri";
import type { NetworkRule, RuleAction } from "@/shared/api/types";
import { formatError } from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { EmptyState } from "@/shared/ui/EmptyState";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";

export function RulesPage() {
  const {
    settings,
    networkRules,
    applyingChanges,
    updateSettings,
    setNetworkRulesOptimistic,
    notify,
  } = useApp();
  const [query, setQuery] = useState("");
  const [busyIds, setBusyIds] = useState<Set<string>>(() => new Set());
  const busyIdsRef = useRef<Set<string>>(new Set());
  const networkRulesRef = useRef(networkRules);
  networkRulesRef.current = networkRules;
  const [ruDirectBusy, setRuDirectBusy] = useState(false);

  const rulesSections = useMemo(
    () => optionalModules.filter((m) => Boolean(m.RulesSection)),
    []
  );

  useEffect(() => {
    if (networkRules.length <= 5 && query) {
      setQuery("");
    }
  }, [networkRules.length, query]);

  const filtered = useMemo(() => {
    if (networkRules.length <= 5) return networkRules;
    const q = query.trim().toLowerCase();
    if (!q) return networkRules;
    return networkRules.filter(
      (r) =>
        r.value.toLowerCase().includes(q) ||
        (r.comment && r.comment.toLowerCase().includes(q))
    );
  }, [networkRules, query]);

  const withRuleBusy = async (ruleId: string, fn: () => Promise<void>) => {
    if (busyIdsRef.current.has(ruleId)) return;
    busyIdsRef.current.add(ruleId);
    setBusyIds((prev) => new Set(prev).add(ruleId));
    try {
      await fn();
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      busyIdsRef.current.delete(ruleId);
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(ruleId);
        return next;
      });
    }
  };

  const handleAdd = async (rule: NetworkRule): Promise<boolean> => {
    const normValue = rule.value.trim().toLowerCase();
    const existing =
      networkRulesRef.current.find(
        (r) =>
          r.matchType === rule.matchType &&
          r.value.trim().toLowerCase() === normValue
      ) ?? null;

    if (existing) {
      if (busyIdsRef.current.has(existing.id)) return false;
      busyIdsRef.current.add(existing.id);
      setBusyIds((prev) => new Set(prev).add(existing.id));
      const prevSnapshot = existing;
      const updated: NetworkRule = {
        ...existing,
        value: rule.value,
        action: rule.action,
        enabled: true,
      };
      setNetworkRulesOptimistic((prev) =>
        prev.map((r) => (r.id === existing.id ? updated : r))
      );
      try {
        const saved = await larkApi.saveNetworkRule(updated);
        setNetworkRulesOptimistic((prev) =>
          prev.map((r) => (r.id === existing.id ? saved : r))
        );
        return true;
      } catch (err) {
        setNetworkRulesOptimistic((prev) =>
          prev.map((r) => (r.id === existing.id ? prevSnapshot : r))
        );
        notify(formatError(err), "error");
        return false;
      } finally {
        busyIdsRef.current.delete(existing.id);
        setBusyIds((prev) => {
          const next = new Set(prev);
          next.delete(existing.id);
          return next;
        });
      }
    }

    try {
      const saved = await larkApi.saveNetworkRule(rule);
      setNetworkRulesOptimistic((prev) =>
        prev.some((r) => r.id === saved.id)
          ? prev.map((r) => (r.id === saved.id ? saved : r))
          : [...prev, saved]
      );
      return true;
    } catch (err) {
      notify(formatError(err), "error");
      return false;
    }
  };

  const handleToggle = (rule: NetworkRule, enabled: boolean) => {
    void withRuleBusy(rule.id, async () => {
      const prevSnapshot =
        networkRulesRef.current.find((r) => r.id === rule.id) ?? rule;
      const updated = { ...prevSnapshot, enabled };
      setNetworkRulesOptimistic((prev) =>
        prev.map((r) => (r.id === rule.id ? updated : r))
      );
      try {
        const saved = await larkApi.saveNetworkRule(updated);
        setNetworkRulesOptimistic((prev) =>
          prev.map((r) => (r.id === rule.id ? saved : r))
        );
      } catch (err) {
        setNetworkRulesOptimistic((prev) =>
          prev.map((r) => (r.id === rule.id ? prevSnapshot : r))
        );
        throw err;
      }
    });
  };

  const handleCycleAction = (rule: NetworkRule, action: RuleAction) => {
    void withRuleBusy(rule.id, async () => {
      const prevSnapshot =
        networkRulesRef.current.find((r) => r.id === rule.id) ?? rule;
      const updated = { ...prevSnapshot, action };
      setNetworkRulesOptimistic((prev) =>
        prev.map((r) => (r.id === rule.id ? updated : r))
      );
      try {
        const saved = await larkApi.saveNetworkRule(updated);
        setNetworkRulesOptimistic((prev) =>
          prev.map((r) => (r.id === rule.id ? saved : r))
        );
      } catch (err) {
        setNetworkRulesOptimistic((prev) =>
          prev.map((r) => (r.id === rule.id ? prevSnapshot : r))
        );
        throw err;
      }
    });
  };

  const handleDelete = (ruleId: string) => {
    void withRuleBusy(ruleId, async () => {
      const currentList = networkRulesRef.current;
      const prevIdx = currentList.findIndex((r) => r.id === ruleId);
      const prevSnapshot = prevIdx >= 0 ? currentList[prevIdx] : null;
      setNetworkRulesOptimistic((prev) => prev.filter((r) => r.id !== ruleId));
      try {
        await larkApi.deleteNetworkRule(ruleId);
      } catch (err) {
        if (prevSnapshot) {
          setNetworkRulesOptimistic((prev) => {
            if (prev.some((r) => r.id === ruleId)) return prev;
            const next = [...prev];
            const insertAt = Math.min(Math.max(0, prevIdx), next.length);
            next.splice(insertAt, 0, prevSnapshot);
            return next;
          });
        }
        throw err;
      }
    });
  };

  const handleToggleRuDirect = async (ruDirect: boolean) => {
    if (ruDirectBusy) return;
    setRuDirectBusy(true);
    try {
      await updateSettings({ ruDirect });
    } finally {
      setRuDirectBusy(false);
    }
  };

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      {/* Header */}
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
            Правила
          </h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {networkRules.length}
          </span>
          {(busyIds.size > 0 || ruDirectBusy || applyingChanges) && (
            <span className="animate-lark-fade inline-flex items-center gap-1 rounded-md border border-[var(--status-warn)]/25 bg-[var(--status-warn)]/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-warn)]">
              <CircleNotch weight="bold" className="h-3 w-3 animate-spin" />
              Применение…
            </span>
          )}
        </div>

        {networkRules.length > 5 && (
          <div className="relative w-[220px]">
            <MagnifyingGlass
              weight="bold"
              className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
            />
            <input
              type="text"
              data-lark-search="true"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Фильтр правил…"
              className="h-7.5 w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] pr-2.5 pl-8 text-[12px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none select-text"
            />
          </div>
        )}
      </div>

      {/* Compact RU -> Direct toggle bar */}
      <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5">
        <Tooltip content="Домены .ru, .рф, .su, geosite:category-ru и geoip:RU направляются напрямую с домашнего IP (кроме приложений с Kill-Switch)">
          <div className="flex items-center gap-2.5">
            <GlobeSimple
              weight="duotone"
              className="h-4 w-4 text-[var(--text-secondary)]"
            />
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
          checked={settings.ruDirect}
          disabled={ruDirectBusy}
          onChange={(ruDirect) => void handleToggleRuDirect(ruDirect)}
          size="md"
          tone="accent"
          ariaLabel="Включить RU Direct"
        />
      </div>

      {/* Inline Add Rule Bar */}
      <AddRuleBar onAdd={handleAdd} />

      {/* Rules list + Optional module sections */}
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto pr-0.5 pb-2">
        <div className="space-y-1.5">
          {filtered.length === 0 ? (
            <EmptyState
              icon={<GitBranch weight="duotone" className="h-5 w-5" />}
              title={
                networkRules.length === 0
                  ? "Нет пользовательских правил"
                  : "Совпадений не найдено"
              }
            />
          ) : (
            filtered.map((rule) => (
              <RuleRow
                key={rule.id}
                rule={rule}
                busy={busyIds.has(rule.id)}
                onToggle={handleToggle}
                onCycleAction={handleCycleAction}
                onDelete={handleDelete}
              />
            ))
          )}
        </div>

        {rulesSections.length > 0 && (
          <div className="space-y-3 pt-1">
            {rulesSections.map((mod) =>
              mod.RulesSection ? <mod.RulesSection key={mod.id} /> : null
            )}
          </div>
        )}
      </div>
    </div>
  );
}
