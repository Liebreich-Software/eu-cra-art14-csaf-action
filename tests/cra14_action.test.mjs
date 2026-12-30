import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const engine = require(path.join(ROOT, "src", "cra14-engine.js"));
const { runCra14Audit } = require(path.join(ROOT, "src", "runner.js"));

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("1. GREEN: 100% complete Art. 14(1)-(2) vulnerability emits valid CSAF 2.0 VEX + ENISA SRP + SHA-256", () => {
  const ws = mkTmp("cra14-pass-");
  fs.copyFileSync(path.join(ROOT, "examples", "valid_psirt_vuln_advisory.json"), path.join(ws, "adv.json"));
  const ghOut = path.join(ws, "gh_out.txt");
  const ghSum = path.join(ws, "gh_sum.md");

  const res = runCra14Audit({
    inputFile: "adv.json",
    workspaceRoot: ws,
    outputDir: "out",
    nowUtc: "2026-12-30T04:00:00Z",
    failOnOverdue: "true",
    failOnIncomplete: "true",
    githubOutputPath: ghOut,
    githubSummaryPath: ghSum,
  });

  assert.equal(res.exitCode, 0);
  assert.equal(res.report.completenessPct, 100);
  assert.equal(res.report.missingFields.length, 0);
  assert.equal(res.report.deadlines.stage24h.utc, "2026-12-31T00:00:00.000Z");
  assert.equal(res.report.deadlines.stage72h.utc, "2027-01-02T00:00:00.000Z");
  assert.equal(res.report.deadlines.stageFinal.utc, "2027-01-13T14:00:00.000Z");
  assert.match(res.sha256Hex, /^[0-9a-f]{64}$/);

  const csaf = JSON.parse(fs.readFileSync(res.csafPath, "utf8"));
  assert.equal(csaf.document.csaf_version, "2.0");
  assert.equal(csaf.document.category, "csaf_vex");
  assert.equal(csaf.vulnerabilities[0].cve, "CVE-2026-48192");
  assert.equal(csaf.product_tree.full_product_names[0].product_identification_helper.purl, "pkg:npm/helios-rpc-deserializer@2.1.4");

  const enisa = JSON.parse(fs.readFileSync(res.enisaPath, "utf8"));
  assert.equal(enisa.sha256_integrity_digest, res.sha256Hex);
  assert.match(fs.readFileSync(ghOut, "utf8"), /completeness-pct=100/);
  assert.ok(fs.readFileSync(ghSum, "utf8").includes("Art. 14 Dossier Ready (100% Complete)"));
  fs.rmSync(ws, { recursive: true, force: true });
});

test("2. GREEN: Art. 14(3)-(4) incident track clamps 1-month deadline accurately (non-leap 2027-02-28 & leap 2028-02-29)", () => {
  const ws = mkTmp("cra14-inc-");
  fs.copyFileSync(path.join(ROOT, "examples", "valid_incident_advisory.json"), path.join(ws, "inc.json"));
  const res = runCra14Audit({
    inputFile: "inc.json",
    workspaceRoot: ws,
    outputDir: "out",
    nowUtc: "2027-01-28T12:00:00Z",
    failOnOverdue: "true",
    failOnIncomplete: "true",
  });
  assert.equal(res.exitCode, 0);
  // 2027-01-28 + 72h = 2027-01-31 -> +1 calendar month clamped to 2027-02-28
  assert.equal(res.report.deadlines.stage72h.utc, "2027-01-31T10:00:00.000Z");
  assert.equal(res.report.deadlines.stageFinal.utc, "2027-02-28T10:00:00.000Z");

  // Leap year check: 2028-01-31 -> 2028-02-29
  const leapEnd = engine.addCalendarMonthUtc(new Date("2028-01-31T10:00:00Z"));
  assert.equal(leapEnd.toISOString(), "2028-02-29T10:00:00.000Z");
  fs.rmSync(ws, { recursive: true, force: true });
});

test("3. RED: Overdue 24h/72h clock AND incomplete mandatory fields fail CI gate (exitCode=1)", () => {
  const ws = mkTmp("cra14-red-");
  fs.copyFileSync(path.join(ROOT, "examples", "overdue_and_incomplete_advisory.json"), path.join(ws, "bad.json"));
  const res = runCra14Audit({
    inputFile: "bad.json",
    workspaceRoot: ws,
    outputDir: "out",
    nowUtc: "2026-12-30T04:00:00Z",
    failOnOverdue: "true",
    failOnIncomplete: "true",
  });
  assert.equal(res.exitCode, 1);
  assert.equal(res.report.deadlines.stage24h.urgency.code, "OVERDUE");
  assert.equal(res.report.deadlines.stage72h.urgency.code, "OVERDUE");
  assert.equal(res.report.missingFields.length, 2);
  assert.equal(res.gateReasons.length, 2);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("4. RED: Invalid CVSS (>10), malformed CVE, and future awareness fail closed (exitCode=2)", () => {
  const ws = mkTmp("cra14-invalid-");
  const base = JSON.parse(fs.readFileSync(path.join(ROOT, "examples", "valid_psirt_vuln_advisory.json"), "utf8"));

  const badCvss = runCra14Audit({ payload: { ...base, cvssScore: "11.5" }, workspaceRoot: ws, outputDir: "o1", nowUtc: "2026-12-30T04:00:00Z" });
  assert.equal(badCvss.exitCode, 2);
  assert.match(badCvss.error, /CVSS/);

  const badCve = runCra14Audit({ payload: { ...base, cveId: "NOT-A-CVE" }, workspaceRoot: ws, outputDir: "o2", nowUtc: "2026-12-30T04:00:00Z" });
  assert.equal(badCve.exitCode, 2);
  assert.match(badCve.error, /CVE-YYYY-NNNN/);

  const futureTs = runCra14Audit({ payload: { ...base, awarenessIso: "2027-06-01T00:00:00Z" }, workspaceRoot: ws, outputDir: "o3", nowUtc: "2026-12-30T04:00:00Z" });
  assert.equal(futureTs.exitCode, 2);
  assert.match(futureTs.error, /future/);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("5. RED -> GREEN: CWE-1236 formula injection neutralized in CSV dossier export", () => {
  const ws = mkTmp("cra14-cwe-");
  const base = JSON.parse(fs.readFileSync(path.join(ROOT, "examples", "valid_psirt_vuln_advisory.json"), "utf8"));
  const res = runCra14Audit({
    payload: { ...base, manufacturer: "=CMD|' /C calc'!A0", mitigation: "@HYPERLINK(1)" },
    workspaceRoot: ws,
    outputDir: "out",
    nowUtc: "2026-12-30T04:00:00Z",
  });
  const csv = fs.readFileSync(res.csvPath, "utf8");
  assert.ok(csv.includes("'=CMD|' /C calc'!A0"));
  assert.ok(csv.includes("'@HYPERLINK(1)"));
  assert.equal(/,=CMD\|/.test(csv), false);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("6. RED: Workspace jail (fs.realpathSync) blocks .. traversal and symlink escapes (exitCode=2)", () => {
  const parent = mkTmp("cra14-jail-");
  const ws = path.join(parent, "ws");
  fs.mkdirSync(ws);
  const outside = path.join(parent, "outside.json");
  fs.copyFileSync(path.join(ROOT, "examples", "valid_psirt_vuln_advisory.json"), outside);
  fs.symlinkSync(outside, path.join(ws, "link.json"));

  const r1 = runCra14Audit({ inputFile: "../outside.json", workspaceRoot: ws, outputDir: "out" });
  assert.equal(r1.exitCode, 2);
  assert.match(r1.error, /Workspace jail violation/);

  const r2 = runCra14Audit({ inputFile: "link.json", workspaceRoot: ws, outputDir: "out" });
  assert.equal(r2.exitCode, 2);
  assert.match(r2.error, /Workspace jail violation/);

  fs.copyFileSync(outside, path.join(ws, "ok.json"));
  const r3 = runCra14Audit({ inputFile: "ok.json", workspaceRoot: ws, outputDir: "../escape_dir" });
  assert.equal(r3.exitCode, 2);
  assert.match(r3.error, /Workspace jail violation/);
  fs.rmSync(parent, { recursive: true, force: true });
});

test("7. GREEN: CLI end-to-end exit codes (valid=0, overdue/incomplete=1)", () => {
  const ws = mkTmp("cra14-cli-");
  const cli = path.join(ROOT, "src", "cli.js");
  fs.copyFileSync(path.join(ROOT, "examples", "valid_psirt_vuln_advisory.json"), path.join(ws, "ok.json"));
  fs.copyFileSync(path.join(ROOT, "examples", "overdue_and_incomplete_advisory.json"), path.join(ws, "bad.json"));

  const out = execFileSync(process.execPath, [
    cli, "--input", "ok.json", "--workspace", ws, "--output-dir", "out-ok", "--now-utc", "2026-12-30T04:00:00Z",
  ], { encoding: "utf8" });
  assert.ok(out.includes("Art. 14 Dossier Ready (100% Complete)"));

  let rc = 0;
  try {
    execFileSync(process.execPath, [
      cli, "--input", "bad.json", "--workspace", ws, "--output-dir", "out-bad", "--now-utc", "2026-12-30T04:00:00Z",
    ], { encoding: "utf8", stdio: "pipe" });
  } catch (err) {
    rc = err.status;
  }
  assert.equal(rc, 1);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("8. RED -> GREEN: Zero-egress static audit (0 network APIs in src/)", () => {
  const srcDir = path.join(ROOT, "src");
  for (const f of fs.readdirSync(srcDir)) {
    const code = fs.readFileSync(path.join(srcDir, f), "utf8");
    for (const bad of [/\bfetch\s*\(/, /node:https?/, /require\(["']https?["']\)/, /XMLHttpRequest/, /net\.connect/]) {
      assert.equal(bad.test(code), false, `Forbidden network primitive ${bad} in src/${f}`);
    }
  }
});
