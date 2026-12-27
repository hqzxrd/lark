/**
 * Client-side validation and canonical normalization for domain and IP CIDR routing rules.
 */

import type { RuleMatchType } from "@/shared/api/types";
import { RULE_VALIDATION_MESSAGES } from "@/shared/i18n";

export type RuleValidationResult = { value: string; error: null } | { value: null; error: string };

const MAX_DNS_NAME_LEN = 253;
const MAX_IPV4_OCTET = 255;
const MAX_IPV4_PREFIX = 32;
const MAX_IPV6_PREFIX = 128;

const ASCII_DNS_REGEX = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

export function validateAndNormalizeRuleValue(matchType: RuleMatchType, raw: string): RuleValidationResult {
  const cleaned = raw.trim();
  if (!cleaned) {
    return { value: null, error: RULE_VALIDATION_MESSAGES.emptyValue };
  }
  if (/[\s,\r\n]/.test(cleaned)) {
    return {
      value: null,
      error: RULE_VALIDATION_MESSAGES.whitespaceOrComma,
    };
  }

  switch (matchType) {
    case "domain":
      return validateDomain(cleaned, false);
    case "domainSuffix":
      return validateDomain(cleaned, true);
    case "domainKeyword":
      return { value: cleaned.toLowerCase(), error: null };
    case "ipCidr":
      return validateIpv4Cidr(cleaned);
    case "ipCidr6":
      return validateIpv6Cidr(cleaned);
  }
}

function validateDomain(raw: string, allowWildcardPrefix: boolean): RuleValidationResult {
  const invalid: RuleValidationResult = {
    value: null,
    error: RULE_VALIDATION_MESSAGES.invalidDomain,
  };
  if (!allowWildcardPrefix && (raw.includes("*") || raw.includes("+") || raw.startsWith("."))) {
    return {
      value: null,
      error: RULE_VALIDATION_MESSAGES.exactDomainWildcard,
    };
  }

  const stripped = allowWildcardPrefix ? raw.replace(/^(\*\.|\+\.|\.)+/, "") : raw;
  const cleaned = stripped.replace(/\.+$/, "");
  if (!cleaned || /[*+%/\\:]|\.\./.test(cleaned) || cleaned.startsWith("[")) {
    return invalid;
  }

  let ascii = "";
  try {
    const url = new URL(`http://${cleaned}`);
    if (url.pathname !== "/" || url.search || url.hash || url.username || url.password || url.port) {
      return invalid;
    }
    ascii = url.hostname.toLowerCase();
  } catch {
    return invalid;
  }

  const labels = ascii.split(".");
  const lastLabel = labels[labels.length - 1] ?? "";
  if (!ascii || ascii.length > MAX_DNS_NAME_LEN || !ASCII_DNS_REGEX.test(ascii) || /^\d+$/.test(lastLabel)) {
    return invalid;
  }
  return { value: ascii, error: null };
}

function validateIpv4Cidr(cleaned: string): RuleValidationResult {
  const [ipPart, prefixPart, extra] = cleaned.split("/");
  if (extra !== undefined) {
    return {
      value: null,
      error: RULE_VALIDATION_MESSAGES.invalidIpv4Cidr,
    };
  }
  const octets = ipPart.split(".");
  const invalidOctet = octets.some(
    (o) => !/^\d{1,3}$/.test(o) || (o.length > 1 && o.startsWith("0")) || Number(o) > MAX_IPV4_OCTET,
  );
  if (octets.length !== 4 || invalidOctet) {
    return {
      value: null,
      error: RULE_VALIDATION_MESSAGES.invalidIpv4Address,
    };
  }
  if (prefixPart === undefined) {
    return { value: `${ipPart}/${MAX_IPV4_PREFIX}`, error: null };
  }
  if (!/^\d{1,2}$/.test(prefixPart) || Number(prefixPart) > MAX_IPV4_PREFIX) {
    return {
      value: null,
      error: RULE_VALIDATION_MESSAGES.invalidIpv4Prefix(MAX_IPV4_PREFIX),
    };
  }
  return { value: `${ipPart}/${Number(prefixPart)}`, error: null };
}

function validateIpv6Cidr(cleaned: string): RuleValidationResult {
  const invalid: RuleValidationResult = {
    value: null,
    error: RULE_VALIDATION_MESSAGES.invalidIpv6Cidr,
  };
  const [rawIpPart, prefixPart, extra] = cleaned.split("/");
  if (extra !== undefined || !rawIpPart) return invalid;

  const hasOpen = rawIpPart.startsWith("[");
  const hasClose = rawIpPart.endsWith("]");
  if (hasOpen !== hasClose) return invalid;

  const ipPart = hasOpen ? rawIpPart.slice(1, -1) : rawIpPart;
  if (!ipPart?.includes(":") || /[[\]%]/.test(ipPart)) {
    return invalid;
  }

  try {
    const url = new URL(`http://[${ipPart}]/`);
    if (
      !url.hostname.startsWith("[") ||
      !url.hostname.endsWith("]") ||
      url.pathname !== "/" ||
      url.search ||
      url.hash ||
      url.port ||
      url.username ||
      url.password
    ) {
      return invalid;
    }
  } catch {
    return invalid;
  }

  if (prefixPart === undefined) {
    return { value: `${ipPart.toLowerCase()}/${MAX_IPV6_PREFIX}`, error: null };
  }
  if (!/^\d{1,3}$/.test(prefixPart) || Number(prefixPart) > MAX_IPV6_PREFIX) {
    return {
      value: null,
      error: RULE_VALIDATION_MESSAGES.invalidIpv6Prefix(MAX_IPV6_PREFIX),
    };
  }
  return { value: `${ipPart.toLowerCase()}/${Number(prefixPart)}`, error: null };
}
