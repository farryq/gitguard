import { describe, expect, it } from "vitest";
import { auditRepoSnapshot } from "../src/auditor.js";

describe("gitguard v0.2.0 rules", () => {
  it("flags GIT007-MISSING-SECURITY-POLICY and GIT008-INSECURE-HTTP-REMOTE", () => {
    const f = auditRepoSnapshot({
      gitignore: ".env\n*.pem\n",
      files: ["LICENSE", "README.md"],
      configText: '[remote "origin"]\n  url = http://github.com/acme/app.git\n',
    });
    expect(f.some((x) => x.rule === "GIT007-MISSING-SECURITY-POLICY")).toBe(true);
    expect(f.some((x) => x.rule === "GIT008-INSECURE-HTTP-REMOTE")).toBe(true);
  });
});
