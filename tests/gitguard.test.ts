import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("gitguard", () => {
  it("catches missing .env/*.pem ignores, committed secrets, sslVerify=false & missing LICENSE", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("GIT002-GITIGNORE-MISSING-ENV")).toBe(true);
    expect(rules.has("GIT003-GITIGNORE-MISSING-KEYS")).toBe(true);
    expect(rules.has("GIT004-SENSITIVE-FILE-IN-REPO")).toBe(true);
    expect(rules.has("GIT005-SSL-VERIFY-DISABLED")).toBe(true);
    expect(rules.has("GIT006-MISSING-LICENSE")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
