import { describe, it, expect } from "vitest";
import { isPrivateIPv6 } from "../../server.js";

describe("SSRF Prevention - isPrivateIPv6", () => {
  it("should return false for non-string inputs", () => {
    expect(isPrivateIPv6(null as any)).toBe(false);
    expect(isPrivateIPv6(undefined as any)).toBe(false);
    expect(isPrivateIPv6(12345 as any)).toBe(false);
    expect(isPrivateIPv6({ ip: "::1" } as any)).toBe(false);
    expect(isPrivateIPv6(["::1"] as any)).toBe(false);
    expect(isPrivateIPv6(true as any)).toBe(false);
  });

  it("should return false for non-IPv6 strings and malformed inputs", () => {
    expect(isPrivateIPv6("not-an-ip")).toBe(false);
    expect(isPrivateIPv6("127.0.0.1")).toBe(false);
    expect(isPrivateIPv6("")).toBe(false);
    expect(isPrivateIPv6("   ")).toBe(false);
    expect(isPrivateIPv6("::ffff:invalid.ip")).toBe(false);
    expect(isPrivateIPv6("256.256.256.256")).toBe(false);
    expect(isPrivateIPv6("[127.0.0.1]")).toBe(false);
    expect(isPrivateIPv6("][")).toBe(false);
    expect(isPrivateIPv6("::ffff:999.999.999.999")).toBe(false);
  });

  it("should handle bracketed IPv6, whitespace, and case insensitivity", () => {
    expect(isPrivateIPv6("  [::1]  ")).toBe(true);
    expect(isPrivateIPv6("[FE80::1]")).toBe(true);
    expect(isPrivateIPv6("FC00::1")).toBe(true);
    expect(isPrivateIPv6("  FD12:3456:789A:1::1  ")).toBe(true);
    expect(isPrivateIPv6("[2001:4860:4860::8888]")).toBe(false);
  });

  it("should return false for public IPv6 addresses", () => {
    expect(isPrivateIPv6("2001:4860:4860::8888")).toBe(false); // Google DNS
    expect(isPrivateIPv6("2606:4700:4700::1111")).toBe(false); // Cloudflare DNS
    expect(isPrivateIPv6("2607:f8b0:4005:805::200e")).toBe(false);
  });

  it("should return true for Loopback (::1)", () => {
    expect(isPrivateIPv6("::1")).toBe(true);
    expect(isPrivateIPv6("0:0:0:0:0:0:0:1")).toBe(true);
    expect(isPrivateIPv6("[::1]")).toBe(true);
  });

  it("should return true for Unspecified (::)", () => {
    expect(isPrivateIPv6("::")).toBe(true);
    expect(isPrivateIPv6("0:0:0:0:0:0:0:0")).toBe(true);
    expect(isPrivateIPv6("[::]")).toBe(true);
  });

  it("should return true for Unique Local Addresses (ULA) fc00::/7", () => {
    expect(isPrivateIPv6("fc00::1")).toBe(true);
    expect(isPrivateIPv6("fd00::1")).toBe(true);
    expect(isPrivateIPv6("fd12:3456:789a:1::1")).toBe(true);
    expect(isPrivateIPv6("[fd12:3456:789a:1::1]")).toBe(true);
  });

  it("should return true for Link-Local addresses fe80::/10", () => {
    expect(isPrivateIPv6("fe80::1")).toBe(true);
    expect(isPrivateIPv6("fe90::")).toBe(true);
    expect(isPrivateIPv6("feaa::")).toBe(true);
    expect(isPrivateIPv6("febf::")).toBe(true);
    expect(isPrivateIPv6("[fe80::1234:5678:9abc]")).toBe(true);
  });

  it("should block deprecated site-local fec0::/10, multicast ff00::/8, padded loopback, NAT64, 6to4, and Teredo", () => {
    expect(isPrivateIPv6("fec0::")).toBe(true);
    expect(isPrivateIPv6("fed0::1")).toBe(true);
    expect(isPrivateIPv6("ff02::1")).toBe(true);
    expect(isPrivateIPv6("::0001")).toBe(true);
    expect(isPrivateIPv6("0:0:0:0:0:ffff:127.0.0.1")).toBe(true);
    expect(isPrivateIPv6("::ffff:7f00:1")).toBe(true);
    expect(isPrivateIPv6("64:ff9b::127.0.0.1")).toBe(true);
    expect(isPrivateIPv6("64:ff9b::169.254.169.254")).toBe(true);
    expect(isPrivateIPv6("2002:7f00:0001::1")).toBe(true);
    expect(isPrivateIPv6("2002:a9fe:a9fe::1")).toBe(true);
    expect(isPrivateIPv6("2001:0000::1")).toBe(true);
  });

  it("should return true for IPv4-mapped private IPv6 addresses", () => {
    // Loopback 127.0.0.1
    expect(isPrivateIPv6("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateIPv6("[::ffff:127.0.0.1]")).toBe(true);
    // 10.0.0.0/8
    expect(isPrivateIPv6("::ffff:10.0.0.1")).toBe(true);
    // 172.16.0.0/12
    expect(isPrivateIPv6("::ffff:172.16.0.1")).toBe(true);
    // 192.168.0.0/16
    expect(isPrivateIPv6("::ffff:192.168.1.1")).toBe(true);
    // 169.254.0.0/16
    expect(isPrivateIPv6("::ffff:169.254.1.1")).toBe(true);
    // 0.0.0.0
    expect(isPrivateIPv6("::ffff:0.0.0.0")).toBe(true);
    // 100.64.0.0/10 (CGNAT)
    expect(isPrivateIPv6("::ffff:100.64.1.1")).toBe(true);
  });

  it("should return false for IPv4-mapped public IPv6 addresses", () => {
    expect(isPrivateIPv6("::ffff:8.8.8.8")).toBe(false);
    expect(isPrivateIPv6("::ffff:1.1.1.1")).toBe(false);
    expect(isPrivateIPv6("[::ffff:142.250.190.46]")).toBe(false);
    expect(isPrivateIPv6("64:ff9b::8.8.8.8")).toBe(false);
  });
});
