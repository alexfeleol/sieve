import { describe, it, expect } from "vitest";
import { escapeHtml } from "../../server";

describe("escapeHtml Utility", () => {
  it("escapes HTML special characters to prevent XSS", () => {
    const input = `<script>alert("XSS & 'test'")</script>`;
    const output = escapeHtml(input);
    expect(output).toBe(`&lt;script&gt;alert(&quot;XSS &amp; &#39;test&#39;&quot;)&lt;/script&gt;`);
  });

  it("leaves standard alphanumeric strings unchanged", () => {
    const input = "Usuario Seguro 123";
    expect(escapeHtml(input)).toBe("Usuario Seguro 123");
  });

  it("handles empty or non-string inputs gracefully", () => {
    expect(escapeHtml("")).toBe("");
    expect(escapeHtml(null as any)).toBe("");
    expect(escapeHtml(undefined as any)).toBe("");
    expect(escapeHtml(12345 as any)).toBe("");
  });

  it("escapes single and double quotes correctly", () => {
    expect(escapeHtml(`"hello"`)).toBe("&quot;hello&quot;");
    expect(escapeHtml(`'world'`)).toBe("&#39;world&#39;");
  });
});
