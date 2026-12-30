"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const engine = require("./cra14-engine.js");

function parseBool(val, defaultValue) {
  if (val === undefined || val === null || String(val).trim() === "") return defaultValue;
  const s = String(val).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(s)) return true;
  if (["false", "0", "no", "off"].includes(s)) return false;
  return defaultValue;
}

function resolveInsideJail(targetPath, jailRoot, mustExist) {
  if (!targetPath || typeof targetPath !== "string") {
    throw new Error("Path must be a non-empty string.");
  }
  const realJail = fs.realpathSync(path.resolve(jailRoot));
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(realJail, targetPath);

  if (mustExist) {
    if (!fs.existsSync(candidate)) {
      throw new Error(`Input file not found: ${targetPath}`);
    }
    const realTarget = fs.realpathSync(candidate);
    const rel = path.relative(realJail, realTarget);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`Workspace jail violation: '${targetPath}' resolves outside workspace root.`);
    }
    return realTarget;
  }

  let probe = candidate;
  const tail = [];
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    tail.unshift(path.basename(probe));
    probe = parent;
  }
  const realBase = fs.realpathSync(probe);
  const fullNormalized = path.resolve(realBase, ...tail);
  const rel = path.relative(realJail, fullNormalized);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Workspace jail violation: output path '${targetPath}' escapes workspace root.`);
  }
  return fullNormalized;
}

function escMd(s) {
  return String(s === undefined || s === null ? "" : s)
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

function buildMarkdownSummary(report, sha256Hex) {
  const n = report.normalized;
  const d = report.deadlines;
  const overdue24 = d.stage24h.remaining.overdue;
  const overdue72 = d.stage72h.remaining.overdue;
  const lines = [];
  lines.push("## EU CRA (`Reg. (EU) 2024/2847`) Art. 14 — ENISA SRP & OASIS CSAF 2.0 VEX Dossier");
  lines.push("");
  if (overdue24 || overdue72) {
    lines.push(`> **STATUTORY CLOCK OVERDUE:** 24h=${d.stage24h.urgency.code} · 72h=${d.stage72h.urgency.code} — immediate ENISA/CSIRT filing required!`);
  } else if (report.missingFields.length > 0) {
    lines.push(`> **Incomplete Art. 14 Dossier (${report.completenessPct}%):** Missing ${report.missingFields.length} mandatory field(s): ${report.missingFields.join("; ")}.`);
  } else {
    lines.push(`> **Art. 14 Dossier Ready (100% Complete):** Valid OASIS CSAF 2.0 VEX + ENISA SRP JSON generated locally (SHA-256: \`${sha256Hex.slice(0, 16)}...\`).`);
  }
  lines.push("");
  lines.push("| Statutory Stage | Clause | Deadline (CET/CEST) | Deadline (UTC) | Status |");
  lines.push("|---|---|---|---|---|");
  lines.push(`| ${escMd(d.stage24h.stage)} | ${escMd(d.stage24h.clause)} | ${escMd(d.stage24h.cet)} | \`${d.stage24h.utc}\` | **${d.stage24h.urgency.label}** (${d.stage24h.remaining.label}) |`);
  lines.push(`| ${escMd(d.stage72h.stage)} | ${escMd(d.stage72h.clause)} | ${escMd(d.stage72h.cet)} | \`${d.stage72h.utc}\` | **${d.stage72h.urgency.label}** (${d.stage72h.remaining.label}) |`);
  lines.push(`| ${escMd(d.stageFinal.stage)} | ${escMd(d.stageFinal.clause)} | ${escMd(d.stageFinal.cet)} | \`${d.stageFinal.utc}\` | ${d.stageFinal.urgency.label} (${d.stageFinal.remaining.label}) |`);
  lines.push("");
  lines.push("| Metadata | Value |");
  lines.push("|---|---|");
  lines.push(`| Report Ref / Track | \`${escMd(n.report_ref)}\` · ${escMd(n.track_label)} |`);
  lines.push(`| Manufacturer / Product | ${escMd(n.manufacturer)} — ${escMd(n.product_name)} |`);
  lines.push(`| Vulnerability / CVSS / PURL | \`${escMd(n.cve_or_cwe_id)}\` · CVSS ${n.cvss_score === null ? "n/a" : n.cvss_score} · \`${escMd(n.affected_purl)}\` |`);
  lines.push(`| Designated CSIRT | ${escMd(n.designated_csirt)} |`);
  lines.push(`| Completeness | **${report.completenessPct}%** (${report.missingFields.length} missing) |`);
  lines.push(`| Local SHA-256 Digest | \`${sha256Hex}\` |`);
  lines.push("");
  lines.push("_100% local zero-egress execution · Technical dossier generator, not legal advice. Interactive browser-RAM CRA Art. 14 generator & VS Code SBOM/CRA Guard Pro: [liebreichsoftware.com/tools/eu-cra-art14-enisa-report/](https://liebreichsoftware.com/tools/eu-cra-art14-enisa-report/) · [liebreichsoftware.com/apps/sbom-cra-guard/](https://liebreichsoftware.com/apps/sbom-cra-guard/)_");
  return lines.join("\n") + "\n";
}

function writeGithubOutput(outputFile, kv) {
  if (!outputFile) return;
  const lines = Object.entries(kv).map(([k, v]) => `${k}=${String(v ?? "").replace(/\r?\n/g, " ")}`);
  fs.appendFileSync(outputFile, lines.join("\n") + "\n", "utf8");
}

function runCra14Audit(options) {
  const jailRoot = options.workspaceRoot || process.env.GITHUB_WORKSPACE || process.cwd();
  const outputDirRaw = options.outputDir || "cra-art14-dossier";
  const nowUtc = options.nowUtc && String(options.nowUtc).trim() ? String(options.nowUtc).trim() : undefined;
  const failOnOverdue = parseBool(options.failOnOverdue, true);
  const failOnIncomplete = parseBool(options.failOnIncomplete, true);
  const writeSummary = parseBool(options.writeSummary, true);
  const githubOutputPath = options.githubOutputPath || process.env.GITHUB_OUTPUT || "";
  const githubSummaryPath = options.githubSummaryPath || process.env.GITHUB_STEP_SUMMARY || "";

  let payload = options.payload;
  let safeOutputDir;
  try {
    if (payload === undefined) {
      const safeInput = resolveInsideJail(options.inputFile, jailRoot, true);
      payload = JSON.parse(fs.readFileSync(safeInput, "utf8"));
    }
    safeOutputDir = resolveInsideJail(outputDirRaw, jailRoot, false);
  } catch (err) {
    return { exitCode: 2, error: err.message };
  }

  const report = engine.evaluateReport(payload, nowUtc);
  if (!report.valid) {
    return {
      exitCode: 2,
      error: `CRA Art. 14 validation failed: ${(report.errors || []).join(" | ")}`,
      report,
    };
  }

  const canonical = engine.buildCanonicalPayloadString(report);
  const sha256Hex = crypto.createHash("sha256").update(canonical, "utf8").digest("hex");

  const csafObj = engine.buildCsafAdvisoryJson(report, sha256Hex);
  const enisaObj = engine.buildEnisaSrpJson(report, sha256Hex);
  const csvContent = engine.buildSafeCsv(report, sha256Hex);
  const mdContent = buildMarkdownSummary(report, sha256Hex);

  fs.mkdirSync(safeOutputDir, { recursive: true });
  const csafPath = path.join(safeOutputDir, "csaf-2.0-vex.json");
  const enisaPath = path.join(safeOutputDir, "enisa-srp.json");
  const csvPath = path.join(safeOutputDir, "cra-art14-dossier.csv");
  const mdPath = path.join(safeOutputDir, "cra-art14-summary.md");

  fs.writeFileSync(csafPath, JSON.stringify(csafObj, null, 2) + "\n", "utf8");
  fs.writeFileSync(enisaPath, JSON.stringify(enisaObj, null, 2) + "\n", "utf8");
  fs.writeFileSync(csvPath, csvContent, "utf8");
  fs.writeFileSync(mdPath, mdContent, "utf8");

  const outputs = {
    valid: "true",
    "completeness-pct": String(report.completenessPct),
    "missing-fields-count": String(report.missingFields.length),
    "stage24h-urgency": report.deadlines.stage24h.urgency.code,
    "stage72h-urgency": report.deadlines.stage72h.urgency.code,
    "stage24h-deadline-utc": report.deadlines.stage24h.utc,
    "stage72h-deadline-utc": report.deadlines.stage72h.utc,
    "stage-final-deadline-utc": report.deadlines.stageFinal.utc,
    "sha256-digest": sha256Hex,
    "csaf-vex-path": csafPath,
    "enisa-srp-path": enisaPath,
    "csv-path": csvPath,
  };

  writeGithubOutput(githubOutputPath, outputs);
  if (writeSummary && githubSummaryPath) {
    fs.appendFileSync(githubSummaryPath, mdContent, "utf8");
  }

  const overdueHit = report.deadlines.stage24h.remaining.overdue || report.deadlines.stage72h.remaining.overdue;
  const incompleteHit = report.missingFields.length > 0;
  let exitCode = 0;
  const gateReasons = [];
  if (failOnOverdue && overdueHit) {
    exitCode = 1;
    gateReasons.push(`CRA Art. 14 statutory clock OVERDUE (24h=${report.deadlines.stage24h.urgency.code}, 72h=${report.deadlines.stage72h.urgency.code})`);
  }
  if (failOnIncomplete && incompleteHit) {
    exitCode = 1;
    gateReasons.push(`Missing ${report.missingFields.length} mandatory Art. 14 field(s): ${report.missingFields.join("; ")}`);
  }

  return {
    exitCode,
    gateReasons,
    report,
    sha256Hex,
    csafObj,
    enisaObj,
    outputs,
    csafPath,
    enisaPath,
    csvPath,
    mdPath,
    markdown: mdContent,
  };
}

module.exports = {
  parseBool,
  resolveInsideJail,
  buildMarkdownSummary,
  runCra14Audit,
};
