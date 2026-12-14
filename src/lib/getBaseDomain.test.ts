import { describe, it, expect } from "vitest";
import { getBaseDomain } from "./getBaseDomain";

describe("getBaseDomain", () => {
  it("should extract domain from a standard HTTP URL", () => {
    expect(getBaseDomain("http://example.com", "")).toBe("example.com");
  });

  it("should extract domain from a standard HTTPS URL", () => {
    expect(getBaseDomain("https://example.com", "")).toBe("example.com");
  });

  it("should remove 'www.' from the hostname", () => {
    expect(getBaseDomain("https://www.example.com", "")).toBe("example.com");
  });

  it("should handle URLs without protocol", () => {
    expect(getBaseDomain("example.com", "")).toBe("example.com");
  });

  it("should handle multi-part TLDs properly (e.g. .com.br)", () => {
    expect(getBaseDomain("https://www.example.com.br", "")).toBe("example.com.br");
    expect(getBaseDomain("https://org.example.net.uk", "")).toBe("example.net.uk");
  });

  it("should extract domain from a URL with multiple subdomains", () => {
    expect(getBaseDomain("https://sub.sub.example.com", "")).toBe("example.com");
  });

  it("should extract domain from email when URL is empty", () => {
    expect(getBaseDomain("", "user@example.org")).toBe("example.org");
  });

  it("should extract domain from email when URL is invalid/empty spaces", () => {
    expect(getBaseDomain("   ", "user@test.net")).toBe("test.net");
  });

  it("should prioritize URL over email when both are provided", () => {
    expect(getBaseDomain("https://domain-from-url.com", "user@domain-from-email.com")).toBe("domain-from-url.com");
  });

  it("should return 'Não especificado' when both inputUrl and email are empty", () => {
    expect(getBaseDomain("", "")).toBe("Não especificado");
  });

  it("should return 'Não especificado' when email is provided without '@' and URL is empty", () => {
    expect(getBaseDomain("", "invalid-email-format")).toBe("Não especificado");
  });

  it("should handle IP addresses as URLs", () => {
    expect(getBaseDomain("http://192.168.1.1", "")).toBe("192.168.1.1");
  });

  it("should handle URL with paths and query strings", () => {
    expect(getBaseDomain("https://www.example.com/path/to/resource?query=123", "")).toBe("example.com");
  });

  it("should trim the inputUrl", () => {
    expect(getBaseDomain("  https://www.example.com/path  ", "")).toBe("example.com");
  });

  it("should treat ww8 and ww7 subdomains as the exact same base domain", () => {
    expect(getBaseDomain("ww8.banksample.com.br", "")).toBe("banksample.com.br");
    expect(getBaseDomain("ww7.banksample.com.br", "")).toBe("banksample.com.br");
    expect(getBaseDomain("https://ww8.banksample.com.br/login", "")).toBe("banksample.com.br");
    expect(getBaseDomain("https://ww7.banksample.com.br/portal", "")).toBe("banksample.com.br");
    expect(getBaseDomain("", "user@ww8.banksample.com.br")).toBe("banksample.com.br");
    expect(getBaseDomain("", "user@ww7.banksample.com.br")).toBe("banksample.com.br");
    expect(getBaseDomain("ww8.banksample.com", "")).toBe("banksample.com");
    expect(getBaseDomain("ww7.banksample.com", "")).toBe("banksample.com");
  });
});
