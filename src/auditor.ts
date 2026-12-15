import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Finding { file: string; line: number; rule: string; severity: Severity; message: string; fix: string; }
export interface AuditReport { scannedFiles: number; totalFindings: number; bySeverity: Record<Severity, number>; findings: Finding[]; }

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv"]);

export function auditRepoSnapshot(opts: {
  gitignore?: string;
  files: string[];
  fileSizes?: Record<string, number>;
  maxFileKb?: number;
  configText?: string;
}): Finding[] {
  const findings: Finding[] = [];
  const gi = opts.gitignore ?? "";

  if (!opts.gitignore) {
    findings.push({ file: ".gitignore", line: 1, rule: "GIT001-MISSING-GITIGNORE", severity: "high", message: "Repository has no .gitignore file, risking accidental commits of secrets and build artifacts.", fix: "Create a .gitignore ignoring .env, *.pem, *.key, and node_modules/." });
  } else {
    if (!/^\.env/m.test(gi)) {
      findings.push({ file: ".gitignore", line: 1, rule: "GIT002-GITIGNORE-MISSING-ENV", severity: "high", message: ".gitignore does not ignore .env files.", fix: "Add .env and .env.* to .gitignore." });
    }
    if (!/\*\.pem|\*\.key/m.test(gi)) {
      findings.push({ file: ".gitignore", line: 1, rule: "GIT003-GITIGNORE-MISSING-KEYS", severity: "medium", message: ".gitignore does not ignore private key files (*.pem / *.key).", fix: "Add *.pem and *.key to .gitignore." });
    }
  }

  const maxBytes = (opts.maxFileKb ?? 5120) * 1024;
  for (const f of opts.files) {
    const base = path.basename(f);
    if (base === ".env" || base === ".env.local" || base === ".env.production" || base === "id_rsa" || /\.(?:pem|key|p12|pfx)$/i.test(base)) {
      findings.push({ file: f, line: 1, rule: "GIT004-SENSITIVE-FILE-IN-REPO", severity: "critical", message: `Sensitive file "${f}" present in repository tree.`, fix: `Remove "${f}" from git tracking (git rm --cached) and rotate any exposed secrets.` });
    }
    const size = opts.fileSizes?.[f];
    if (typeof size === "number" && size > maxBytes) {
      const sizeMb = (size / (1024 * 1024)).toFixed(2);
      findings.push({
        file: f,
        line: 1,
        rule: "GIT009-OVERSIZED-FILE-IN-REPO",
        severity: "high",
        message: `Oversized file "${f}" (${sizeMb} MB) exceeds ${(maxBytes / (1024 * 1024)).toFixed(1)} MB limit and will permanently bloat git history.`,
        fix: `Track "${f}" with Git LFS or add it to .gitignore before committing.`,
      });
    }
  }

  if (opts.configText && /sslVerify\s*=\s*false/i.test(opts.configText)) {
    findings.push({ file: ".git/config", line: 1, rule: "GIT005-SSL-VERIFY-DISABLED", severity: "critical", message: "Git config disables TLS verification (http.sslVerify = false).", fix: "Remove sslVerify = false to protect git fetches against MITM attacks." });
  }

  const lowerFiles = new Set(opts.files.map((f) => path.basename(f).toLowerCase()));
    if (!lowerFiles.has("security.md")) {
    findings.push({ file: "SECURITY.md", line: 1, rule: "GIT007-MISSING-SECURITY-POLICY", severity: "low", message: "Repository lacks a SECURITY.md vulnerability disclosure policy.", fix: "Add SECURITY.md describing how researchers should report vulnerabilities." });
  }
  if (opts.configText && /url\s*=\s*http:\/\//i.test(opts.configText)) {
    findings.push({ file: ".git/config", line: 1, rule: "GIT008-INSECURE-HTTP-REMOTE", severity: "high", message: "Git remote uses plaintext http:// instead of https:// or ssh.", fix: "Switch remote URL to https:// or git@ SSH." });
  }
if (!lowerFiles.has("license") && !lowerFiles.has("license.md") && !lowerFiles.has("license.txt")) {
    findings.push({ file: "LICENSE", line: 1, rule: "GIT006-MISSING-LICENSE", severity: "low", message: "Repository has no LICENSE file.", fix: "Add a LICENSE file (e.g. MIT or Apache-2.0) to clarify usage rights." });
  }

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string, options: { maxFileKb?: number } = {}): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const root = stat.isDirectory() ? abs : path.dirname(abs);
  const files: string[] = [];
  const fileSizes: Record<string, number> = {};

  if (stat.isFile()) {
    const rel = path.basename(abs);
    files.push(rel);
    fileSizes[rel] = stat.size;
  } else {
    const walk = (dir: string, depth: number) => {
      if (depth > 4) return;
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full, depth + 1);
        else if (e.isFile()) {
          const rel = path.relative(root, full).replace(/\\/g, "/");
          files.push(rel);
          try { fileSizes[rel] = fs.statSync(full).size; } catch { /* ignore */ }
        }
      }
    };
    walk(root, 0);
  }

  const giPath = path.join(root, ".gitignore");
  const gitignore = fs.existsSync(giPath) ? fs.readFileSync(giPath, "utf8") : undefined;
  const gitCfgPath = path.join(root, ".git", "config");
  const configText = fs.existsSync(gitCfgPath) ? fs.readFileSync(gitCfgPath, "utf8") : undefined;

  return buildReport(auditRepoSnapshot({ gitignore, files, fileSizes, maxFileKb: options.maxFileKb, configText }), files.length);
}

export function installPreCommitHook(repoRoot: string, maxFileKb = 5120): { hookPath: string; status: "created" | "appended" | "already_installed" } {
  const gitDir = path.join(repoRoot, ".git");
  if (!fs.existsSync(gitDir)) {
    throw new Error(`No .git directory found at ${repoRoot}. Run inside a git repository.`);
  }
  const hooksDir = path.join(gitDir, "hooks");
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, "pre-commit");
  const marker = "# gitguard-pre-commit";
  const snippet = `${marker}\nnpx -y @farryq/gitguard --staged --max-file-kb ${maxFileKb} --fail-on high\n`;
  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, "utf8");
    if (existing.includes(marker)) return { hookPath, status: "already_installed" };
    fs.writeFileSync(hookPath, `${existing.trimEnd()}\n\n${snippet}`, { mode: 0o755 });
    return { hookPath, status: "appended" };
  }
  fs.writeFileSync(hookPath, `#!/bin/sh\nset -e\n\n${snippet}`, { mode: 0o755 });
  return { hookPath, status: "created" };
}

export function buildDemoReport(): AuditReport {
  return buildReport(
    auditRepoSnapshot({
      gitignore: "node_modules/\ndist/\n",
      files: [".gitignore", ".env", "certs/prod.pem", "src/index.ts"],
      configText: "[http]\n\tsslVerify = false\n",
    }),
    4
  );
}
