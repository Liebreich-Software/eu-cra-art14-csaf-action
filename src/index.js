"use strict";

const { runCra14Audit } = require("./runner.js");

function getInput(name, fallback = "") {
  const k1 = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const k2 = "INPUT_" + name.replace(/[- ]/g, "_").toUpperCase();
  if (process.env[k1] !== undefined && process.env[k1] !== "") return process.env[k1].trim();
  if (process.env[k2] !== undefined && process.env[k2] !== "") return process.env[k2].trim();
  return fallback;
}

function main() {
  const outcome = runCra14Audit({
    inputFile: getInput("input-file"),
    outputDir: getInput("output-dir", "cra-art14-dossier"),
    nowUtc: getInput("now-utc", ""),
    failOnOverdue: getInput("fail-on-overdue", "true"),
    failOnIncomplete: getInput("fail-on-incomplete", "true"),
    writeSummary: getInput("write-summary", "true"),
  });

  if (outcome.error) {
    console.error(`::error::${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  console.log(
    `EU CRA Art. 14 Dossier (${outcome.report.normalized.track}): completeness=${outcome.report.completenessPct}%, ` +
      `24h=${outcome.report.deadlines.stage24h.urgency.code}, 72h=${outcome.report.deadlines.stage72h.urgency.code}, ` +
      `sha256=${outcome.sha256Hex}`
  );
  console.log(`CSAF 2.0 VEX : ${outcome.csafPath}`);
  console.log(`ENISA SRP    : ${outcome.enisaPath}`);

  if (outcome.exitCode !== 0) {
    console.error(`::error::${outcome.gateReasons.join(" | ")}`);
    process.exit(outcome.exitCode);
  }
}

main();
