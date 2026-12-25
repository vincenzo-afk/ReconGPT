import { afterEach, describe, expect, it, vi } from "vitest";

const dns = vi.hoisted(() => ({ resolve4: vi.fn(), resolve6: vi.fn() }));
vi.mock("node:dns/promises", () => ({ ...dns, default: dns }));
import { isBlockedHost, isPrivateAddress, mapLimit, resolveAddresses, safeFetch } from "./net";

afterEach(() => vi.unstubAllGlobals());

describe("network boundary", () => {
  it.each(["127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "172.31.0.1", "192.168.1.1", "225.1.1.1", "255.255.255.255", "0.0.0.0", "::", "::1", "[::1]", "::ffff:169.254.169.254", "::ffff:7f00:1", "64:ff9b::7f00:1", "2002:7f00:1::", "fd00::1", "fe80::1%eth0", "not-an-ip"])("rejects %s", address => expect(isPrivateAddress(address)).toBe(true));
  it.each(["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "[2606:4700::1111]"])("accepts %s", address => expect(isPrivateAddress(address)).toBe(false));
  it("blocks internal names, including a trailing dot", () => {
    expect(isBlockedHost("localhost.")).toBe(true);
    expect(isBlockedHost("metadata.google.internal")).toBe(true);
    expect(isBlockedHost("example.com")).toBe(false);
  });
  it("refuses a redirect from a public host into a private network", async () => {
    dns.resolve4.mockResolvedValue(["93.184.216.34"]); dns.resolve6.mockResolvedValue([]);
    const fetcher = vi.fn().mockResolvedValue(new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } }));
    vi.stubGlobal("fetch", fetcher);
    await expect(safeFetch("https://example.com/")).rejects.toThrow("not a permitted public destination");
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it("refuses a host when any of its addresses is private", async () => {
    dns.resolve4.mockResolvedValue(["93.184.216.34", "10.0.0.5"]); dns.resolve6.mockResolvedValue([]);
    const fetcher = vi.fn(); vi.stubGlobal("fetch", fetcher);
    await expect(safeFetch("https://rebind.example.com/")).rejects.toThrow("not a permitted");
    expect(fetcher).not.toHaveBeenCalled();
  });
  it("reports a failed lookup instead of treating it as a missing host", async () => {
    dns.resolve4.mockRejectedValue(Object.assign(new Error("x"), { code: "ENOTFOUND" })); dns.resolve6.mockRejectedValue(Object.assign(new Error("x"), { code: "ENODATA" }));
    expect(await resolveAddresses("gone.example.com")).toEqual([]);
    dns.resolve4.mockRejectedValue(Object.assign(new Error("x"), { code: "ETIMEOUT" })); vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    await expect(resolveAddresses("unknown.example.com")).rejects.toThrow("DNS did not answer");
  });
  it("keeps order and respects the concurrency ceiling", async () => {
    let active = 0; let peak = 0;
    const output = await mapLimit([1, 2, 3, 4, 5], 2, async value => { active += 1; peak = Math.max(peak, active); await new Promise(done => setTimeout(done, 2)); active -= 1; return value * 2; });
    expect(output).toEqual([2, 4, 6, 8, 10]); expect(peak).toBe(2);
  });
});
