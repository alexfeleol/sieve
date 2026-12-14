import { describe, it, expect } from "vitest";
import { getMatchedIrrelevantRules } from "../../server";

describe("getMatchedIrrelevantRules", () => {
  it("returns empty array when cred or irrelevantRules is missing or invalid", () => {
    expect(getMatchedIrrelevantRules(null, [])).toEqual([]);
    expect(getMatchedIrrelevantRules(undefined, [])).toEqual([]);
    expect(getMatchedIrrelevantRules({}, null as any)).toEqual([]);
    expect(getMatchedIrrelevantRules({}, undefined as any)).toEqual([]);
    expect(getMatchedIrrelevantRules({}, "not-an-array" as any)).toEqual([]);
  });

  it("skips disabled rules", () => {
    const cred = { email: "test@example.com" };
    const rules = [
      { id: "r1", name: "Disabled Rule", enabled: false, type: "email_contains", value: "example" },
      { id: "r2", name: "Enabled Rule", enabled: true, type: "email_contains", value: "example" },
    ];
    const result = getMatchedIrrelevantRules(cred, rules);
    expect(result).toEqual(["Enabled Rule"]);
  });

  it("skips rules with empty values including empty regex_match and unsafe ReDoS patterns", () => {
    const cred = { email: "test@example.com" };
    const rules = [
      { id: "r1", name: "Empty Value Non-Regex", enabled: true, type: "email_contains", value: "" },
      { id: "r2", name: "Empty Value Regex", enabled: true, type: "regex_match", value: "" },
      { id: "r3", name: "ReDoS Pattern", enabled: true, type: "regex_match", value: "(a+)+$" },
      { id: "r4", name: "Safe Regex", enabled: true, type: "regex_match", value: "^test@" },
    ];
    const result = getMatchedIrrelevantRules(cred, rules);
    expect(result).toEqual(["Safe Regex"]);
  });

  it("matches email_contains rule type", () => {
    const cred = { email: "user.name@company.org" };
    const rules = [
      { id: "r1", name: "Company Rule", enabled: true, type: "email_contains", value: "company" },
      { id: "r2", name: "Other Rule", enabled: true, type: "email_contains", value: "other" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual(["Company Rule"]);
  });

  it("matches email_ends rule type", () => {
    const cred = { email: "john@test.com" };
    const rules = [
      { id: "r1", name: "Domain Ends Com", enabled: true, type: "email_ends", value: "test.com" },
      { id: "r2", name: "Domain Ends Org", enabled: true, type: "email_ends", value: "test.org" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual(["Domain Ends Com"]);

    // Testing with @ domain match
    const cred2 = { email: "alice@company.com" };
    const rules2 = [
      { id: "r1", name: "At Company", enabled: true, type: "email_ends", value: "company.com" },
    ];
    expect(getMatchedIrrelevantRules(cred2, rules2)).toEqual(["At Company"]);
  });

  it("matches url_contains rule type", () => {
    const cred = { url: "https://internal.dev.local/login" };
    const rules = [
      { id: "r1", name: "Dev Local", enabled: true, type: "url_contains", value: "dev.local" },
      { id: "r2", name: "Prod Local", enabled: true, type: "url_contains", value: "prod.local" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual(["Dev Local"]);
  });

  it("matches username_contains rule type", () => {
    const cred = { username: "admin_test_user" };
    const rules = [
      { id: "r1", name: "Admin Check", enabled: true, type: "username_contains", value: "admin_test" },
      { id: "r2", name: "Guest Check", enabled: true, type: "username_contains", value: "guest" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual(["Admin Check"]);
  });

  it("matches ip_equals rule type", () => {
    const cred = { ipAddress: "192.168.1.50" };
    const rules = [
      { id: "r1", name: "IP Exact/Contains Match", enabled: true, type: "ip_equals", value: "192.168.1.50" },
      { id: "r2", name: "IP Subnet Match", enabled: true, type: "ip_equals", value: "192.168.1." },
      { id: "r3", name: "IP No Match", enabled: true, type: "ip_equals", value: "10.0.0.1" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual([
      "IP Exact/Contains Match",
      "IP Subnet Match",
    ]);
  });

  it("matches any_contains rule type across email, username, url, ipAddress, and source", () => {
    const rules = [
      { id: "r1", name: "Match Any", enabled: true, type: "any_contains", value: "keyword" },
    ];

    expect(getMatchedIrrelevantRules({ email: "keyword@test.com" }, rules)).toEqual(["Match Any"]);
    expect(getMatchedIrrelevantRules({ username: "my_keyword_user" }, rules)).toEqual(["Match Any"]);
    expect(getMatchedIrrelevantRules({ url: "http://keyword.com" }, rules)).toEqual(["Match Any"]);
    expect(getMatchedIrrelevantRules({ ipAddress: "10.0.keyword.1" }, rules)).toEqual(["Match Any"]);
    expect(getMatchedIrrelevantRules({ source: "keyword_import.csv" }, rules)).toEqual(["Match Any"]);
    expect(getMatchedIrrelevantRules({ source: "unrelated" }, rules)).toEqual([]);
  });

  it("matches regex_match rule type on email, username, url, or ipAddress without _cachedRegex", () => {
    const rules = [
      { id: "r1", name: "Regex Email", enabled: true, type: "regex_match", value: "^user_\\d+@" },
      { id: "r2", name: "Regex Username", enabled: true, type: "regex_match", value: "^admin_\\d+$" },
      { id: "r3", name: "Regex URL", enabled: true, type: "regex_match", value: "internal\\.net" },
      { id: "r4", name: "Regex IP", enabled: true, type: "regex_match", value: "^10\\.0\\.0\\." },
    ];

    expect(getMatchedIrrelevantRules({ email: "user_123@domain.com" }, rules)).toEqual(["Regex Email"]);
    expect(getMatchedIrrelevantRules({ username: "admin_999" }, rules)).toEqual(["Regex Username"]);
    expect(getMatchedIrrelevantRules({ url: "https://portal.internal.net/login" }, rules)).toEqual(["Regex URL"]);
    expect(getMatchedIrrelevantRules({ ipAddress: "10.0.0.15" }, rules)).toEqual(["Regex IP"]);
    expect(getMatchedIrrelevantRules({ email: "admin@domain.com" }, rules)).toEqual([]);
  });

  it("handles unknown or unsupported rule types gracefully", () => {
    const cred = { email: "test@domain.com" };
    const rules = [
      { id: "r1", name: "Unknown Rule", enabled: true, type: "non_existent_type", value: "test" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual([]);
  });

  it("handles cred objects with null or undefined property values", () => {
    const cred = { email: null, username: undefined, url: null, ipAddress: undefined, source: null };
    const rules = [
      { id: "r1", name: "Email Rule", enabled: true, type: "email_contains", value: "test" },
    ];
    expect(getMatchedIrrelevantRules(cred as any, rules)).toEqual([]);
  });

  it("handles regex compilation errors gracefully", () => {
    const cred = { email: "test@domain.com" };
    const rules = [
      { id: "r1", name: "Invalid Regex", enabled: true, type: "regex_match", value: "[invalid(" },
    ];
    expect(getMatchedIrrelevantRules(cred, rules)).toEqual([]);
  });

  it("uses cached pre-parsed values (_parsedValues) and pre-compiled regex (_cachedRegex) if present", () => {
    const cred = { email: "cached_user@test.com" };
    const rules = [
      {
        id: "r1",
        name: "Pre-parsed Rule",
        enabled: true,
        type: "email_contains",
        value: "different",
        _parsedValues: ["cached_user"],
      },
      {
        id: "r2",
        name: "Pre-compiled Regex Rule",
        enabled: true,
        type: "regex_match",
        value: "different",
        _cachedRegex: /^cached_user@/,
      },
    ];

    expect(getMatchedIrrelevantRules(cred, rules)).toEqual([
      "Pre-parsed Rule",
      "Pre-compiled Regex Rule",
    ]);
  });

  it("uses rule name, fallback to rule value, fallback to rule id for identifier output", () => {
    const cred = { email: "test@domain.com" };
    const rulesWithFallbackId = [
      { id: "id-1", name: "Rule Name", enabled: true, type: "email_contains", value: "test" },
      { id: "id-2", name: "", value: "domain.com", enabled: true, type: "email_contains" },
      { id: "id-3", name: "", value: "", enabled: true, type: "email_contains", _parsedValues: ["test"] },
    ];

    expect(getMatchedIrrelevantRules(cred, rulesWithFallbackId)).toEqual([
      "Rule Name",
      "domain.com",
      "id-3",
    ]);
  });

  it("handles comma-separated value strings in rules without _parsedValues", () => {
    const cred = { email: "admin@secondary.org" };
    const rules = [
      { id: "r1", name: "Multi Value Rule", enabled: true, type: "email_contains", value: " primary.org , secondary.org " },
    ];

    expect(getMatchedIrrelevantRules(cred, rules)).toEqual(["Multi Value Rule"]);
  });
});
