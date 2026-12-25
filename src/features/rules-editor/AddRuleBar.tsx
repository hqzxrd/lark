import { useState, type FormEvent } from "react";
import { Plus } from "@phosphor-icons/react";
import type { NetworkRule, RuleAction, RuleMatchType } from "@/shared/api/types";
import { Button } from "@/shared/ui/Button";

interface AddRuleBarProps {
  onAdd: (rule: NetworkRule) => Promise<boolean>;
}

const MATCH_OPTIONS: Array<{ value: RuleMatchType; label: string; placeholder: string }> = [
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

function validateAndNormalizeRuleValue(
  matchType: RuleMatchType,
  raw: string
): { value: string; error: null } | { value: null; error: string } {
  let cleaned = raw.trim();
  if (!cleaned) {
    return { value: null, error: "Введите значение правила" };
  }
  if (/[\s,\r\n]/.test(cleaned)) {
    return { value: null, error: "Значение не должно содержать пробелы или запятые" };
  }

  switch (matchType) {
    case "domain":
    case "domainSuffix": {
      if (matchType === "domain") {
        if (
          cleaned.includes("*") ||
          cleaned.includes("+") ||
          cleaned.startsWith(".")
        ) {
          return {
            value: null,
            error:
              "Точный домен не должен содержать подстановки (*, +) или ведущую точку",
          };
        }
      } else {
        cleaned = cleaned.replace(/^(\*\.|\+\.|\.)+/, "");
      }
      cleaned = cleaned.replace(/\.+$/, "");
      if (
        !cleaned ||
        cleaned.includes("..") ||
        cleaned.includes("*") ||
        cleaned.includes("+") ||
        cleaned.includes("%") ||
        cleaned.startsWith("[") ||
        cleaned.includes("/") ||
        cleaned.includes("\\") ||
        cleaned.includes(":")
      ) {
        return { value: null, error: "Некорректное доменное имя" };
      }

      let ascii = "";
      try {
        const url = new URL(`http://${cleaned}`);
        if (
          url.pathname !== "/" ||
          Boolean(url.search) ||
          Boolean(url.hash) ||
          Boolean(url.username) ||
          Boolean(url.password) ||
          Boolean(url.port)
        ) {
          return { value: null, error: "Некорректное доменное имя" };
        }
        ascii = url.hostname.toLowerCase();
      } catch {
        return { value: null, error: "Некорректное доменное имя" };
      }

      const asciiDnsRegex =
        /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
      const labels = ascii.split(".");
      const lastLabel = labels[labels.length - 1] ?? "";
      if (
        !ascii ||
        ascii.length > 253 ||
        !asciiDnsRegex.test(ascii) ||
        /^\d+$/.test(lastLabel)
      ) {
        return { value: null, error: "Некорректное доменное имя" };
      }
      return { value: ascii, error: null };
    }
    case "domainKeyword": {
      return { value: cleaned.toLowerCase(), error: null };
    }
    case "ipCidr": {
      const [ipPart, prefixPart, extra] = cleaned.split("/");
      if (extra !== undefined) {
        return { value: null, error: "Некорректный IPv4 CIDR (пример: 10.0.0.0/8)" };
      }
      const octets = ipPart.split(".");
      if (
        octets.length !== 4 ||
        octets.some(
          (o) =>
            !/^\d{1,3}$/.test(o) ||
            (o.length > 1 && o.startsWith("0")) ||
            Number(o) > 255
        )
      ) {
        return { value: null, error: "Некорректный IPv4-адрес (пример: 10.0.0.0/8)" };
      }
      if (prefixPart !== undefined) {
        if (!/^\d{1,2}$/.test(prefixPart) || Number(prefixPart) > 32) {
          return { value: null, error: "Маска IPv4 должна быть от /0 до /32" };
        }
        return { value: `${ipPart}/${Number(prefixPart)}`, error: null };
      }
      return { value: `${ipPart}/32`, error: null };
    }
    case "ipCidr6": {
      const [rawIpPart, prefixPart, extra] = cleaned.split("/");
      if (extra !== undefined || !rawIpPart) {
        return { value: null, error: "Некорректный IPv6 CIDR (пример: fd00::/8)" };
      }
      if (
        (rawIpPart.startsWith("[") || rawIpPart.endsWith("]")) &&
        !(rawIpPart.startsWith("[") && rawIpPart.endsWith("]"))
      ) {
        return { value: null, error: "Некорректный IPv6 CIDR (пример: fd00::/8)" };
      }
      const ipPart =
        rawIpPart.startsWith("[") && rawIpPart.endsWith("]")
          ? rawIpPart.slice(1, -1)
          : rawIpPart;
      if (
        !ipPart ||
        !ipPart.includes(":") ||
        ipPart.includes("[") ||
        ipPart.includes("]") ||
        ipPart.includes("%")
      ) {
        return { value: null, error: "Некорректный IPv6 CIDR (пример: fd00::/8)" };
      }
      try {
        const url = new URL(`http://[${ipPart}]/`);
        if (
          !url.hostname.startsWith("[") ||
          !url.hostname.endsWith("]") ||
          url.pathname !== "/" ||
          Boolean(url.search) ||
          Boolean(url.hash) ||
          Boolean(url.port) ||
          Boolean(url.username) ||
          Boolean(url.password)
        ) {
          return { value: null, error: "Некорректный IPv6 CIDR (пример: fd00::/8)" };
        }
      } catch {
        return { value: null, error: "Некорректный IPv6 CIDR (пример: fd00::/8)" };
      }
      if (prefixPart !== undefined) {
        if (!/^\d{1,3}$/.test(prefixPart) || Number(prefixPart) > 128) {
          return { value: null, error: "Маска IPv6 должна быть от /0 до /128" };
        }
        return { value: `${ipPart.toLowerCase()}/${Number(prefixPart)}`, error: null };
      }
      return { value: `${ipPart.toLowerCase()}/128`, error: null };
    }
  }
}

export function AddRuleBar({ onAdd }: AddRuleBarProps) {
  const [matchType, setMatchType] = useState<RuleMatchType>("domainSuffix");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<RuleAction>("direct");
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);

  const currentOption =
    MATCH_OPTIONS.find((opt) => opt.value === matchType) ?? MATCH_OPTIONS[0];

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
        <select
          value={matchType}
          disabled={submitting}
          onChange={(e) => {
            setMatchType(e.target.value as RuleMatchType);
            if (validationError) setValidationError(null);
          }}
          aria-label="Тип правила"
          className="h-8 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] focus:border-[var(--border-strong)] focus:outline-none cursor-pointer disabled:opacity-50"
        >
          {MATCH_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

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

        <select
          value={action}
          disabled={submitting}
          onChange={(e) => setAction(e.target.value as RuleAction)}
          aria-label="Действие"
          className="h-8 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] focus:border-[var(--border-strong)] focus:outline-none cursor-pointer disabled:opacity-50"
        >
          {ACTION_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <Button
          type="submit"
          variant="primary"
          size="sm"
          disabled={!value.trim()}
          loading={submitting}
        >
          <Plus weight="bold" className="h-3.5 w-3.5" />
          Добавить
        </Button>
      </form>

      {validationError && (
        <div className="px-1 text-[11.5px] text-[var(--status-danger)]">
          {validationError}
        </div>
      )}
    </div>
  );
}
