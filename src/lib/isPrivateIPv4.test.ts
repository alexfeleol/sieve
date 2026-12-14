import { describe, it, expect } from "vitest";
import { isPrivateIPv4 } from "../../server";

describe("isPrivateIPv4", () => {
  it("should return false for invalid IPv4 addresses or non-string/malformed input", () => {
    expect(isPrivateIPv4("invalid-ip")).toBe(false);
    expect(isPrivateIPv4("127.0.0")).toBe(false); // Too short
    expect(isPrivateIPv4("127.0.0.1.1")).toBe(false); // Too long
    expect(isPrivateIPv4("::1")).toBe(false); // IPv6
    expect(isPrivateIPv4("256.0.0.1")).toBe(false); // Invalid octet
    expect(isPrivateIPv4("")).toBe(false);
    expect(isPrivateIPv4(" 127.0.0.1 ")).toBe(false); // Leading/trailing whitespace
    expect(isPrivateIPv4("127.0.0.1/32")).toBe(false); // CIDR notation string
    expect(isPrivateIPv4("127.0.0.-1")).toBe(false); // Negative octet
    expect(isPrivateIPv4("127.0.0.a")).toBe(false); // Alphabetic octet
    // @ts-expect-error intentional non-string runtime input test
    expect(isPrivateIPv4(null)).toBe(false);
    // @ts-expect-error intentional non-string runtime input test
    expect(isPrivateIPv4(undefined)).toBe(false);
    // @ts-expect-error intentional non-string runtime input test
    expect(isPrivateIPv4(127001)).toBe(false);
    // @ts-expect-error intentional non-string runtime input test
    expect(isPrivateIPv4({})).toBe(false);
    // @ts-expect-error intentional non-string runtime input test
    expect(isPrivateIPv4([])).toBe(false);
    // @ts-expect-error intentional non-string runtime input test
    expect(isPrivateIPv4(true)).toBe(false);
  });

  it("should return true for Loopback (127.0.0.0/8) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("127.0.0.0")).toBe(true);
    expect(isPrivateIPv4("127.0.0.1")).toBe(true);
    expect(isPrivateIPv4("127.1.2.3")).toBe(true);
    expect(isPrivateIPv4("127.255.255.255")).toBe(true);
    // Boundaries
    expect(isPrivateIPv4("126.255.255.255")).toBe(false);
    expect(isPrivateIPv4("128.0.0.0")).toBe(false);
  });

  it("should return true for Private Network (10.0.0.0/8) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("10.0.0.0")).toBe(true);
    expect(isPrivateIPv4("10.0.0.1")).toBe(true);
    expect(isPrivateIPv4("10.10.10.10")).toBe(true);
    expect(isPrivateIPv4("10.255.255.255")).toBe(true);
    // Boundaries
    expect(isPrivateIPv4("9.255.255.255")).toBe(false);
    expect(isPrivateIPv4("11.0.0.0")).toBe(false);
  });

  it("should return true for Private Network (172.16.0.0/12) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("172.16.0.0")).toBe(true);
    expect(isPrivateIPv4("172.16.0.1")).toBe(true);
    expect(isPrivateIPv4("172.20.0.0")).toBe(true);
    expect(isPrivateIPv4("172.31.255.255")).toBe(true);
    // Boundary checks outside 172.16.0.0/12
    expect(isPrivateIPv4("172.15.255.255")).toBe(false);
    expect(isPrivateIPv4("172.32.0.0")).toBe(false);
  });

  it("should return true for Private Network (192.168.0.0/16) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("192.168.0.0")).toBe(true);
    expect(isPrivateIPv4("192.168.0.1")).toBe(true);
    expect(isPrivateIPv4("192.168.255.255")).toBe(true);
    // Boundary check outside 192.168.0.0/16
    expect(isPrivateIPv4("192.167.255.255")).toBe(false);
    expect(isPrivateIPv4("192.169.0.0")).toBe(false);
  });

  it("should return true for Link-local (169.254.0.0/16) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("169.254.0.0")).toBe(true);
    expect(isPrivateIPv4("169.254.0.1")).toBe(true);
    expect(isPrivateIPv4("169.254.255.255")).toBe(true);
    // Boundaries
    expect(isPrivateIPv4("169.253.255.255")).toBe(false);
    expect(isPrivateIPv4("169.255.0.0")).toBe(false);
  });

  it("should return true for Unspecified (0.0.0.0/8) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("0.0.0.0")).toBe(true);
    expect(isPrivateIPv4("0.0.0.1")).toBe(true);
    expect(isPrivateIPv4("0.255.255.255")).toBe(true);
    // Boundary
    expect(isPrivateIPv4("1.0.0.0")).toBe(false);
  });

  it("should return true for CGNAT (100.64.0.0/10) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("100.64.0.0")).toBe(true);
    expect(isPrivateIPv4("100.64.0.1")).toBe(true);
    expect(isPrivateIPv4("100.127.255.255")).toBe(true);
    // Boundary checks
    expect(isPrivateIPv4("100.63.255.255")).toBe(false);
    expect(isPrivateIPv4("100.128.0.0")).toBe(false);
  });

  it("should return true for IETF Protocol Assignments (192.0.0.0/24) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("192.0.0.0")).toBe(true);
    expect(isPrivateIPv4("192.0.0.1")).toBe(true);
    expect(isPrivateIPv4("192.0.0.255")).toBe(true);
    // Boundaries
    expect(isPrivateIPv4("192.0.1.0")).toBe(false);
  });

  it("should return true for TEST-NET-1 (192.0.2.0/24) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("192.0.2.0")).toBe(true);
    expect(isPrivateIPv4("192.0.2.1")).toBe(true);
    expect(isPrivateIPv4("192.0.2.255")).toBe(true);
    // Boundaries
    expect(isPrivateIPv4("192.0.1.255")).toBe(false);
    expect(isPrivateIPv4("192.0.3.0")).toBe(false);
  });

  it("should return true for Network Benchmark (198.18.0.0/15) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("198.18.0.0")).toBe(true);
    expect(isPrivateIPv4("198.18.0.1")).toBe(true);
    expect(isPrivateIPv4("198.19.255.255")).toBe(true);
    // Boundary checks
    expect(isPrivateIPv4("198.17.255.255")).toBe(false);
    expect(isPrivateIPv4("198.20.0.0")).toBe(false);
  });

  it("should return true for TEST-NET-2 (198.51.100.0/22) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("198.51.100.0")).toBe(true);
    expect(isPrivateIPv4("198.51.100.1")).toBe(true);
    expect(isPrivateIPv4("198.51.101.50")).toBe(true);
    expect(isPrivateIPv4("198.51.102.200")).toBe(true);
    expect(isPrivateIPv4("198.51.103.255")).toBe(true);
    // Boundary checks
    expect(isPrivateIPv4("198.51.99.255")).toBe(false);
    expect(isPrivateIPv4("198.51.104.0")).toBe(false);
  });

  it("should return true for TEST-NET-3 (203.0.113.0/24) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("203.0.113.0")).toBe(true);
    expect(isPrivateIPv4("203.0.113.1")).toBe(true);
    expect(isPrivateIPv4("203.0.113.255")).toBe(true);
    // Boundaries
    expect(isPrivateIPv4("203.0.112.255")).toBe(false);
    expect(isPrivateIPv4("203.0.114.0")).toBe(false);
  });

  it("should return true for Multicast / Reserved (224.0.0.0/4) and false for adjacent boundaries", () => {
    expect(isPrivateIPv4("224.0.0.0")).toBe(true);
    expect(isPrivateIPv4("224.0.0.1")).toBe(true);
    expect(isPrivateIPv4("239.255.255.255")).toBe(true);
    expect(isPrivateIPv4("240.0.0.1")).toBe(true); // Class E / Reserved
    expect(isPrivateIPv4("255.255.255.255")).toBe(true); // Broadcast
    // Boundaries
    expect(isPrivateIPv4("223.255.255.255")).toBe(false);
  });

  it("should return false for regular public IPs across various ranges", () => {
    expect(isPrivateIPv4("1.1.1.1")).toBe(false);
    expect(isPrivateIPv4("8.8.8.8")).toBe(false);
    expect(isPrivateIPv4("9.0.0.1")).toBe(false);
    expect(isPrivateIPv4("11.1.1.1")).toBe(false);
    expect(isPrivateIPv4("93.184.216.34")).toBe(false);
    expect(isPrivateIPv4("104.21.2.3")).toBe(false);
    expect(isPrivateIPv4("151.101.1.69")).toBe(false);
    expect(isPrivateIPv4("172.15.0.1")).toBe(false);
    expect(isPrivateIPv4("172.32.0.1")).toBe(false);
    expect(isPrivateIPv4("192.167.1.1")).toBe(false);
    expect(isPrivateIPv4("192.169.1.1")).toBe(false);
    expect(isPrivateIPv4("223.255.255.254")).toBe(false);
  });
});
