#!/usr/bin/env node
"use strict";

const { runCra14Audit } = require("./runner.js");

function parseArgs(argv) {
  const args = {
    inputFile: "",
    outputDir: "cra-art14-dossier",
    nowUtc: "",
    failOnOverdue: "true",
    failOnIncomplete: "true",
    workspaceRoot: process.cwd(),
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--input" || a === "-i") args.inputFile = argv[++i] || "";
    else if (a === "--output-dir" || a === "-o") args.outputDir = argv[++i] || "cra-art14-dossier";
    else if (a === "--now-utc") args.nowUtc = argv[++i] || "";
    else if (a === "--fail-on-overdue") args.failOnOverdue = argv[++i] || "true";
    else if (a === "--fail-on-incomplete") args.failOnIncomplete = argv[++i] || "true";
    else if (a === "--no-fail") {
      args.failOnOverdue = "false";
      args.failOnIncomplete = "false";
    } else if (a === "--workspace") args.workspaceRoot = argv[++i] || process.cwd();
    else if (!a.startsWith("-") && !args.inputFile) args.inputFile = a;
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.inputFile) {
    console.log(
      [
        "eu-cra-art14-csaf — Zero-Egress EU CRA Art. 14 ENISA SRP & OASIS CSAF 2.0 VEX CLI",
        "",
        "Usage:",
        "  eu-cra-art14-csaf --input <advisory.json> [--output-dir <dir>] [--now-utc <iso>] [--fail-on-overdue true|false] [--fail-on-incomplete true|false]",
        "",
        "Exit codes: 0 = compliant & on time, 1 = overdue 24h/72h clock or missing mandatory Art. 14 fields, 2 = invalid JSON/schema/jail error.",
      ].join("\n")
    );
    process.exit(args.help ? 0 : 2);
  }

  const outcome = runCra14Audit({
    inputFile: args.inputFile,
    outputDir: args.outputDir,
    nowUtc: args.nowUtc,
    failOnOverdue: args.failOnOverdue,
    failOnIncomplete: args.failOnIncomplete,
    writeSummary: false,
    workspaceRoot: args.workspaceRoot,
  });

  if (outcome.error) {
    console.error(`ERROR: ${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  process.stdout.write(outcome.markdown);
  if (outcome.exitCode !== 0) {
    console.error(`GATE FAILED: ${outcome.gateReasons.join(" | ")}`);
  }
  process.exit(outcome.exitCode);
}

main();
