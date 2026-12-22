import { describe, expect, test } from "bun:test";
import { apiStop, limitReset, machine } from "../src/status";

describe("Linux port status.ts metrics and year rollover", () => {
  test("machine() returns positive CPU count, finite load5, and non-negative diskFreeGb", async () => {
    const m = await machine();
    expect(m.cpus).toBeGreaterThan(0);
    expect(m.diskFreeGb).not.toBeNull();
    expect(m.diskFreeGb!).toBeGreaterThanOrEqual(0);
    expect(Number.isFinite(m.load5)).toBe(true);
  });

  test("limitReset() rejects unknown months and handles New Year rollover (Dec 28, 2026 -> Jan 4, 2027)", () => {
    const dec28 = Date.parse("2026-12-28T10:00:00Z");
    expect(limitReset("You've hit your weekly limit · resets Foo 4 at 11pm (Europe/Moscow)", dec28)).toBeUndefined();
    const reset = limitReset("You've hit your weekly limit · resets Jan 4 at 11pm (Europe/Moscow)", dec28);
    expect(reset).toBeDefined();
    expect(new Date(reset!).getUTCFullYear()).toBe(2027);
    expect(reset!).toBeGreaterThan(dec28);
    expect(apiStop("You've hit your weekly limit · resets Jan 4 at 11pm (Europe/Moscow)", dec28)).toContain("лимит");
  });
});
