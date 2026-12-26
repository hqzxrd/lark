import { describe, expect, test } from "bun:test";
import { selectCollapsedWarnings } from "@/pages/dashboard/WarningsBar";
import { WARNING_CODES } from "@/shared/api/constants";
import type { FormattedWarning } from "@/shared/i18n";

function makeWarning(code: string, title = code): FormattedWarning {
  return { code, severity: "warn", title, detail: `${title} detail` };
}

describe("selectCollapsedWarnings", () => {
  test("returns all warnings when count is within the collapsed limit", () => {
    const warnings = [makeWarning("A"), makeWarning("B")];
    expect(selectCollapsedWarnings(warnings)).toEqual(warnings);
  });

  test("slices to first two when no system proxy warning is present", () => {
    const warnings = [makeWarning("A"), makeWarning("B"), makeWarning("C")];
    expect(selectCollapsedWarnings(warnings)).toEqual([warnings[0], warnings[1]]);
  });

  test("keeps WINDOWS_SYSTEM_PROXY_ACTIVE visible when it appears past the collapsed limit", () => {
    const sysProxy = makeWarning(WARNING_CODES.WINDOWS_SYSTEM_PROXY_ACTIVE, "System proxy");
    const warnings = [makeWarning("A"), makeWarning("B"), makeWarning("C"), sysProxy];
    expect(selectCollapsedWarnings(warnings)).toEqual([warnings[0], warnings[1], sysProxy]);
  });

  test("does not duplicate WINDOWS_SYSTEM_PROXY_ACTIVE when already in the first two items", () => {
    const sysProxy = makeWarning(WARNING_CODES.WINDOWS_SYSTEM_PROXY_ACTIVE, "System proxy");
    const warnings = [sysProxy, makeWarning("B"), makeWarning("C")];
    expect(selectCollapsedWarnings(warnings)).toEqual([sysProxy, warnings[1]]);
  });
});
