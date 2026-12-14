import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import dns from "dns";
import { isSafeUrl } from "../../server";

describe("isSafeUrl SSRF Prevention Unit Tests", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("URL string parsing & protocol validation", () => {
    it("rejects malformed or invalid URL strings", async () => {
      const result1 = await isSafeUrl("not a url");
      expect(result1.safe).toBe(false);
      expect(result1.error).toBe("URL inválida ou malformada.");

      const result2 = await isSafeUrl("");
      expect(result2.safe).toBe(false);
      expect(result2.error).toBe("URL inválida ou malformada.");

      const result3 = await isSafeUrl("http://");
      expect(result3.safe).toBe(false);
      expect(result3.error).toBe("URL inválida ou malformada.");
    });

    it("rejects unsupported schemes/protocols (e.g., ftp, file, gopher, javascript, data, ws, wss)", async () => {
      const schemes = [
        "ftp://example.com/file.txt",
        "file:///etc/passwd",
        "gopher://example.com",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ws://example.com/socket",
        "wss://example.com/socket"
      ];

      for (const uri of schemes) {
        const res = await isSafeUrl(uri);
        expect(res.safe).toBe(false);
        expect(res.error).toBe("Apenas os protocolos HTTP e HTTPS são permitidos.");
      }
    });

    it("accepts valid http and https protocols", async () => {
      vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "93.184.216.34", family: 4 } as dns.LookupAddress
      ] as any);

      const httpRes = await isSafeUrl("http://example.com");
      expect(httpRes.safe).toBe(true);

      const httpsRes = await isSafeUrl("https://example.com");
      expect(httpsRes.safe).toBe(true);
    });

    it("handles URLs with custom ports and path query fragments", async () => {
      vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "93.184.216.34", family: 4 } as dns.LookupAddress
      ] as any);

      const res = await isSafeUrl("https://example.com:8443/api/v1/resource?query=1#hash");
      expect(res.safe).toBe(true);
    });
  });

  describe("Direct IP hostnames validation", () => {
    it("rejects private/local direct IPv4 hostnames", async () => {
      const ips = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0"
      ];

      for (const ip of ips) {
        const res = await isSafeUrl(`http://${ip}/api`);
        expect(res.safe).toBe(false);
        expect(res.error).toBe("Conexões para endereços de rede privada ou local não são permitidas.");
      }
    });

    it("rejects private/local direct IPv6 hostnames", async () => {
      const ips = ["[::1]", "[fe80::1]", "[fd00::1]", "[::ffff:127.0.0.1]"];

      for (const ip of ips) {
        const res = await isSafeUrl(`http://${ip}/api`);
        expect(res.safe).toBe(false);
        expect(res.error).toBe("Conexões para endereços de rede privada ou local não são permitidas.");
      }
    });

    it("rejects private/local direct IP hostnames with custom ports", async () => {
      const urls = [
        "http://127.0.0.1:8080/api",
        "http://[::1]:3000/api",
        "http://10.0.0.1:9000/health"
      ];

      for (const url of urls) {
        const res = await isSafeUrl(url);
        expect(res.safe).toBe(false);
        expect(res.error).toBe("Conexões para endereços de rede privada ou local não são permitidas.");
      }
    });

    it("allows public direct IPv4 and IPv6 hostnames without DNS lookup", async () => {
      const lookupSpy = vi.spyOn(dns.promises, "lookup");

      const publicIpv4Res = await isSafeUrl("http://8.8.8.8/dns-query");
      expect(publicIpv4Res.safe).toBe(true);

      const publicIpv6Res = await isSafeUrl("http://[2001:4860:4860::8888]/dns-query");
      expect(publicIpv6Res.safe).toBe(true);

      expect(lookupSpy).not.toHaveBeenCalled();
    });
  });

  describe("DNS resolution and re-binding prevention", () => {
    it("allows domain resolving to public IP addresses", async () => {
      const lookupSpy = vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "93.184.216.34", family: 4 } as dns.LookupAddress
      ] as any);

      const res = await isSafeUrl("https://example.com/webhook");
      expect(res.safe).toBe(true);
      expect(res.error).toBeUndefined();
      expect(lookupSpy).toHaveBeenCalledWith("example.com", { all: true });
    });

    it("allows domain resolving to public IPv6 addresses", async () => {
      vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 } as dns.LookupAddress
      ] as any);

      const res = await isSafeUrl("https://ipv6-only.example.com/webhook");
      expect(res.safe).toBe(true);
      expect(res.error).toBeUndefined();
    });

    it("rejects domain resolving to private IPv6 addresses", async () => {
      vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "fd00::1234", family: 6 } as dns.LookupAddress
      ] as any);

      const res = await isSafeUrl("https://private-ipv6.local/webhook");
      expect(res.safe).toBe(false);
      expect(res.error).toBe("O domínio aponta para uma faixa de IP privado ou local não permitida.");
    });

    it("rejects domain resolving to private IP addresses", async () => {
      vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "127.0.0.1", family: 4 } as dns.LookupAddress
      ] as any);

      const res = await isSafeUrl("https://localhost.localdomain/webhook");
      expect(res.safe).toBe(false);
      expect(res.error).toBe("O domínio aponta para uma faixa de IP privado ou local não permitida.");
    });

    it("rejects domain resolving to multiple IP addresses if any address is private", async () => {
      vi.spyOn(dns.promises, "lookup").mockResolvedValue([
        { address: "93.184.216.34", family: 4 } as dns.LookupAddress,
        { address: "10.0.0.5", family: 4 } as dns.LookupAddress
      ] as any);

      const res = await isSafeUrl("https://rebinding-attack.com/webhook");
      expect(res.safe).toBe(false);
      expect(res.error).toBe("O domínio aponta para uma faixa de IP privado ou local não permitida.");
    });

    it("rejects requests when DNS resolution fails", async () => {
      vi.spyOn(dns.promises, "lookup").mockRejectedValue(new Error("ENOTFOUND"));

      const res = await isSafeUrl("https://unresolvable-domain-name.invalid/webhook");
      expect(res.safe).toBe(false);
      expect(res.error).toBe("Não foi possível resolver o domínio informado: unresolvable-domain-name.invalid");
    });
  });

  describe("SSO outbound endpoint protection", () => {
    it("blocks private and cloud metadata URLs in verifySsoCredential without issuing fetch", async () => {
      const { verifySsoCredential } = await import("../../server");
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      const res = await verifySsoCredential(
        { ssoType: "generic_oidc", ssoTokenUrl: "http://169.254.169.254/latest/meta-data/" },
        "alice",
        "alice@empresa.com.br",
        "SecretPass123!"
      );

      expect(res.status).toBe("error");
      expect(res.message).toContain("rede privada ou local");
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("blocks non-HTTP schemes in verifySsoCredential without issuing fetch", async () => {
      const { verifySsoCredential } = await import("../../server");
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      const res = await verifySsoCredential(
        { ssoType: "okta", ssoTokenUrl: "file:///etc/passwd" },
        "alice",
        "alice@empresa.com.br",
        "SecretPass123!"
      );

      expect(res.status).toBe("error");
      expect(res.message).toContain("HTTP e HTTPS");
      expect(fetchSpy).not.toHaveBeenCalled();
    });
  });
});
