import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { auditRepoSnapshot, installPreCommitHook } from "../src/auditor.js";

describe("gitguard v0.3.0 oversized binary guard & pre-commit hook", () => {
  it("flags oversized files above maxFileKb threshold", () => {
    const findings = auditRepoSnapshot({
      gitignore: ".env\n*.pem\n",
      files: [".gitignore", "LICENSE", "SECURITY.md", "assets/model.bin"],
      fileSizes: { "assets/model.bin": 8 * 1024 * 1024 },
      maxFileKb: 5120,
    });
    expect(findings.some((f) => f.rule === "GIT009-OVERSIZED-FILE-IN-REPO")).toBe(true);
  });

  it("installs pre-commit hook safely and idempotently", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gg-hook-"));
    fs.mkdirSync(path.join(tmp, ".git", "hooks"), { recursive: true });
    const first = installPreCommitHook(tmp, 2048);
    expect(first.status).toBe("created");
    expect(fs.readFileSync(first.hookPath, "utf8")).toContain("--max-file-kb 2048");
    expect(installPreCommitHook(tmp, 2048).status).toBe("already_installed");
  });
});
