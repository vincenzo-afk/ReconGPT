import { afterEach, describe, expect, it, vi } from "vitest";
const system = vi.hoisted(() => ({ resolve4: vi.fn(), resolve6: vi.fn(), resolveMx: vi.fn(), resolveTxt: vi.fn(), resolveNs: vi.fn(), resolveCname: vi.fn(), resolveCaa: vi.fn(), reverse: vi.fn() }));
vi.mock("node:dns/promises", () => ({ ...system, default: system }));
import { isDefinitiveAbsence, resetResolverForTests, resolve4, resolveMx, resolveTxt, reverseNameForTests } from "./dns";

const fail = (code: string) => Object.assign(new Error(code), { code });
const answer = (body: unknown) => { const fetcher = vi.fn(async () => Response.json(body)); vi.stubGlobal("fetch", fetcher); return fetcher; };
afterEach(() => { vi.unstubAllGlobals(); vi.clearAllMocks(); resetResolverForTests(); });

describe("DNS resolver", () => {
  it("falls back to HTTPS when the local resolver refuses, then stops retrying it", async () => {
    system.resolveMx.mockRejectedValue(fail("ECONNREFUSED"));
    answer({ Status: 0, Answer: [{ type: 15, data: "10 mail.example.com." }] });
    expect(await resolveMx("example.com")).toEqual([{ priority: 10, exchange: "mail.example.com" }]);
    await resolveMx("example.com");
    expect(system.resolveMx).toHaveBeenCalledTimes(1);
  });
  it("trusts a definitive local answer without a second lookup", async () => {
    system.resolve4.mockRejectedValue(fail("ENOTFOUND")); const fetcher = answer({});
    await expect(resolve4("missing.example.com")).rejects.toSatisfy(isDefinitiveAbsence);
    expect(fetcher).not.toHaveBeenCalled();
  });
  it("separates absence from failure in HTTPS replies", async () => {
    system.resolve4.mockRejectedValue(fail("ETIMEOUT"));
    answer({ Status: 3 }); await expect(resolve4("a.example.com")).rejects.toMatchObject({ code: "ENOTFOUND" });
    answer({ Status: 0, Answer: [{ type: 5, data: "x." }] }); await expect(resolve4("b.example.com")).rejects.toMatchObject({ code: "ENODATA" });
    answer({ Status: 2 }); await expect(resolve4("c.example.com")).rejects.toSatisfy((error: unknown) => !isDefinitiveAbsence(error));
  });
  it("rejoins chunked TXT values and builds reverse names", async () => {
    system.resolveTxt.mockRejectedValue(fail("ECONNREFUSED"));
    answer({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 " "-all"' }, { type: 16, data: "plain" }] });
    expect((await resolveTxt("example.com")).map(row => row.join(""))).toEqual(["v=spf1 -all", "plain"]);
    expect(reverseNameForTests("1.2.3.4")).toBe("4.3.2.1.in-addr.arpa");
    expect(reverseNameForTests("2001:db8::1")).toBe("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
  });
});
