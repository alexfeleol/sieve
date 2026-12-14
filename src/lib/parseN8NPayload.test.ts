import { describe, it, expect } from "vitest";
import { parseN8NPayload } from "../../server";

describe("parseN8NPayload", () => {
  describe("JSON Payload Parsing", () => {
    it("parses a single JSON object with standard and Portuguese alias keys", () => {
      const jsonText = JSON.stringify({
        usuario: "admin_user",
        email: "admin@corp.com",
        senha: "SecretPassword123!",
        url: "https://vpn.corp.com",
        breach_source: "Leak_2025",
        cpf: "123.456.789-00",
        user_agent: "Mozilla/5.0",
        ip: "192.168.1.100",
        nome: "John Doe",
        cargo: "Security Analyst",
        empresa: "Corp Inc"
      });

      const result = parseN8NPayload(jsonText, {});
      expect(result).toHaveLength(1);
      expect(result[0]).toMatchObject({
        username: "admin_user",
        email: "admin@corp.com",
        password: "SecretPassword123!",
        url: "https://vpn.corp.com",
        source: "Leak_2025",
        cpf: "123.456.789-00",
        userAgent: "Mozilla/5.0",
        ipAddress: "192.168.1.100",
        name: "John Doe",
        occupation: "Security Analyst",
        companyName: "Corp Inc"
      });
    });

    it("parses an array of JSON objects with extended stealer and malware fields", () => {
      const jsonText = JSON.stringify([
        {
          username: "user1",
          email: "user1@domain.com",
          password: "pass1",
          mail_domain: "domain.com",
          password_hash: "5f4dcc3b5aa765d61d8327deb882cf99",
          cnpj: "12.345.678/0001-90",
          rg: "1234567",
          genero: "M",
          mother_name: "Jane Doe",
          telefone: "11999998888",
          endereco: "Rua A, 123",
          hostname: "DESKTOP-123",
          malware_installation_path: "C:\\Users\\user1\\AppData\\Local\\Temp\\malware.exe",
          hardware_id: "HWID-998877",
          stealer_family: "RedLine",
          package_name: "com.example.app",
          entry_emails: "entry1@domain.com",
          entry_phones: "11988887777"
        }
      ]);

      const result = parseN8NPayload(jsonText, {});
      expect(result).toHaveLength(1);
      expect(result[0]).toMatchObject({
        username: "user1",
        email: "user1@domain.com",
        password: "pass1",
        mailDomain: "domain.com",
        passwordHash: "5f4dcc3b5aa765d61d8327deb882cf99",
        cnpj: "12.345.678/0001-90",
        rg: "1234567",
        gender: "M",
        motherName: "Jane Doe",
        phone: "11999998888",
        address: "Rua A, 123",
        hostname: "DESKTOP-123",
        malwareInstallationPath: "C:\\Users\\user1\\AppData\\Local\\Temp\\malware.exe",
        hardwareId: "HWID-998877",
        stealerFamily: "RedLine",
        packageName: "com.example.app",
        entryEmails: "entry1@domain.com",
        entryPhones: "11988887777"
      });
    });

    it("falls back to default empty strings for missing fields in JSON object", () => {
      const jsonText = JSON.stringify({ email: "simple@test.com" });
      const result = parseN8NPayload(jsonText, {});
      expect(result).toHaveLength(1);
      expect(result[0].email).toBe("simple@test.com");
      expect(result[0].username).toBe("");
      expect(result[0].password).toBe("");
      expect(result[0].cpf).toBe("");
    });
  });

  describe("CSV / Delimited Payload Parsing with Headers", () => {
    it("parses CSV with header row using default mapping and semicolon delimiter", () => {
      const csvText = `email;senha;usuario;fonte;url
user1@test.com;Pass123!;user1;Breach2024;https://portal.com
user2@test.com;Pass456!;user2;Breach2024;https://portal.com`;

      const result = parseN8NPayload(csvText, null);
      expect(result).toHaveLength(2);
      expect(result[0]).toEqual({
        email: "user1@test.com",
        password: "Pass123!",
        username: "user1",
        source: "Breach2024",
        url: "https://portal.com"
      });
      expect(result[1]).toEqual({
        email: "user2@test.com",
        password: "Pass456!",
        username: "user2",
        source: "Breach2024",
        url: "https://portal.com"
      });
    });

    it("parses CSV using custom db.csvHeaderMapping", () => {
      const dbMock = {
        csvHeaderMapping: {
          email: "correo,email",
          password: "clave,pass",
          username: "login,alias",
          source: "origen",
          url: "sitio"
        }
      };

      const csvText = `Correo,Clave,Email,Origen,Sitio
alice@example.com;Pass789;alice@example.com;DarkWeb;https://example.com`;

      const result = parseN8NPayload(csvText, dbMock);
      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        email: "alice@example.com",
        password: "Pass789",
        source: "DarkWeb",
        url: "https://example.com"
      });
    });

    it("handles CSV with comma delimiter and extended columns", () => {
      const csvText = `Email,Password,IP Address,Stealer Family
bob@test.com,Password123,10.0.0.1,Vidar`;

      const result = parseN8NPayload(csvText, {});
      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        email: "bob@test.com",
        password: "Password123",
        ipAddress: "10.0.0.1",
        stealerFamily: "Vidar"
      });
    });
  });

  describe("Headerless / Plain Text Line Parsing", () => {
    it("parses 2-part lines containing an email address as username and email", () => {
      const plainText = `alex@domain.com;secret123
beta@domain.com,secret321`;

      const result = parseN8NPayload(plainText, {});
      expect(result).toHaveLength(2);
      expect(result[0]).toEqual({
        username: "alex",
        email: "alex@domain.com",
        password: "secret123"
      });
      expect(result[1]).toEqual({
        username: "beta",
        email: "beta@domain.com",
        password: "secret321"
      });
    });

    it("parses 2-part lines without email as username and password", () => {
      const plainText = `sysadmin;complexpass123`;

      const result = parseN8NPayload(plainText, {});
      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        username: "sysadmin",
        email: "",
        password: "complexpass123"
      });
    });

    it("parses 3-part lines as username, email, and password", () => {
      const plainText = `john_doe;john@company.com;MyPass2025!`;

      const result = parseN8NPayload(plainText, {});
      expect(result).toHaveLength(1);
      expect(result[0]).toEqual({
        username: "john_doe",
        email: "john@company.com",
        password: "MyPass2025!"
      });
    });
  });

  describe("Edge Cases and Error Handling", () => {
    it("returns an empty array for empty string or whitespace input", () => {
      expect(parseN8NPayload("", {})).toEqual([]);
      expect(parseN8NPayload("   \n\t  ", {})).toEqual([]);
    });

    it("falls back to CSV parsing when JSON string is malformed", () => {
      const invalidJsonText = `[{ "email": "test@domain.com", "password": "abc"`; // missing closing bracket

      const result = parseN8NPayload(invalidJsonText, {});
      // Falls back to line/CSV parsing
      expect(Array.isArray(result)).toBe(true);
    });

    it("skips blank lines in CSV payloads", () => {
      const csvText = `email;password

user1@test.com;pass1

user2@test.com;pass2
`;

      const result = parseN8NPayload(csvText, {});
      expect(result).toHaveLength(2);
    });
  });
});
