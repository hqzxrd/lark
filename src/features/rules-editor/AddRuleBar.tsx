/**
 * Inline form for validating and adding domain or IP CIDR network routing rules.
 */

import { Plus } from "@phosphor-icons/react";
import { type FormEvent, useState } from "react";
import type { NetworkRule, RuleAction, RuleMatchType } from "@/shared/api/types";
import { Button } from "@/shared/ui/Button";
import { Select } from "@/shared/ui/Select";
import { validateAndNormalizeRuleValue } from "./rule-validation";

interface AddRuleBarProps {
  onAdd: (rule: NetworkRule) => Promise<boolean>;
}

const MATCH_OPTIONS: Array<{
  value: RuleMatchType;
  label: string;
  placeholder: string;
}> = [
  { value: "domainSuffix", label: "Суффикс", placeholder: "example.com" },
  { value: "domain", label: "Домен", placeholder: "api.example.com" },
  { value: "domainKeyword", label: "Ключ", placeholder: "analytics" },
  { value: "ipCidr", label: "IPv4 CIDR", placeholder: "10.0.0.0/8" },
  { value: "ipCidr6", label: "IPv6 CIDR", placeholder: "fd00::/8" },
];

const ACTION_OPTIONS: Array<{ value: RuleAction; label: string }> = [
  { value: "direct", label: "Direct" },
  { value: "proxy", label: "Proxy" },
  { value: "block", label: "Block" },
];

export function AddRuleBar({ onAdd }: AddRuleBarProps) {
  const [matchType, setMatchType] = useState<RuleMatchType>("domainSuffix");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<RuleAction>("direct");
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);

  const currentOption = MATCH_OPTIONS.find((opt) => opt.value === matchType) ?? MATCH_OPTIONS[0];

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    const validated = validateAndNormalizeRuleValue(matchType, value);
    if (validated.error !== null) {
      setValidationError(validated.error);
      return;
    }
    setValidationError(null);
    setSubmitting(true);
    try {
      const ok = await onAdd({
        id: crypto.randomUUID ? crypto.randomUUID() : `rule-${Date.now()}`,
        matchType,
        value: validated.value,
        action,
        enabled: true,
        comment: null,
      });
      if (ok) {
        setValue("");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-1.5">
      <form
        onSubmit={handleSubmit}
        className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2"
      >
        <Select
          size="md"
          value={matchType}
          disabled={submitting}
          onChange={(e) => {
            setMatchType(e.target.value as RuleMatchType);
            if (validationError) setValidationError(null);
          }}
          aria-label="Тип правила"
        >
          {MATCH_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </Select>

        <input
          type="text"
          value={value}
          disabled={submitting}
          onChange={(e) => {
            setValue(e.target.value);
            if (validationError) setValidationError(null);
          }}
          placeholder={currentOption.placeholder}
          spellCheck={false}
          className="h-8 min-w-[180px] flex-1 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 font-mono text-[12px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none select-text disabled:opacity-50"
        />

        <Select
          size="md"
          value={action}
          disabled={submitting}
          onChange={(e) => setAction(e.target.value as RuleAction)}
          aria-label="Действие"
        >
          {ACTION_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </Select>

        <Button type="submit" variant="primary" size="sm" disabled={!value.trim()} loading={submitting}>
          <Plus weight="bold" className="h-3.5 w-3.5" />
          Добавить
        </Button>
      </form>

      {validationError && <div className="px-1 text-[11.5px] text-[var(--status-danger)]">{validationError}</div>}
    </div>
  );
}
