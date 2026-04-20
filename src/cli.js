#!/usr/bin/env node
// src/cli.js
// valtik-source-map-sentinel entry point

import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import os from "node:os";
import { fileURLToPath } from "node:url";
import chalk from "chalk";

import { crawl } from "./crawl.js";
import { detectMaps } from "./mapdetect.js";
import { reconstruct } from "./reconstruct.js";
import { scanDir } from "./scan.js";
import {
  printHeader,
  printCrawlStep,
  printDetectStep,
  printReconstructStep,
  printFindings,
  printSummary,
  countBySeverity,
  writeJsonReport,
  writeMarkdownReport
} from "./report.js";
import { severityRank } from "./patterns.js";

const VERSION = "0.1.0";
const DEFAULT_UA = `valtik-source-map-sentinel/${VERSION}`;

function parseArgs(argv) {
  const args = {
    _: [],
    depth: 2,
    output: null,
    keepSources: false,
    codenames: [],
    json: false,
    maxBundles: 50,
    timeout: 15,
    userAgent: DEFAULT_UA,
    failOn: null,
    maxMapSize: 50 * 1024 * 1024,
    rateLimitMs: 1000,
    help: false,
    version: false
  };
  const a = argv.slice(2);
  while (a.length) {
    const tok = a.shift();
    switch (tok) {
      case "--help":
      case "-h": args.help = true; break;
      case "--version":
      case "-v": args.version = true; break;
      case "--depth": args.depth = parseInt(a.shift(), 10); break;
      case "--output": args.output = a.shift(); break;
      case "--keep-sources": args.keepSources = true; break;
      case "--codenames": args.codenames = (a.shift() || "").split(",").map((s) => s.trim()).filter(Boolean); break;
      case "--json": args.json = true; break;
      case "--max-bundles": args.maxBundles = parseInt(a.shift(), 10); break;
      case "--timeout": args.timeout = parseInt(a.shift(), 10); break;
      case "--user-agent": args.userAgent = a.shift(); break;
      case "--fail-on": args.failOn = a.shift(); break;
      case "--max-map-size": args.maxMapSize = parseInt(a.shift(), 10); break;
      case "--rate-limit-ms": args.rateLimitMs = parseInt(a.shift(), 10); break;
      default:
        if (tok.startsWith("--")) {
          throw new Error(`Unknown option: ${tok}`);
        }
        args._.push(tok);
    }
  }
  return args;
}

function help() {
  return `
Usage: valtik-source-map-sentinel <url> [options]

Detect exposed source maps on a production website, reconstruct
the original sources, and grep for leaked secrets, internal
routes, and unreleased features.

Arguments:
  url                    Target URL (e.g., https://app.example.com)

Options:
  --depth <n>            Crawl depth (default: 2)
  --output <dir>         Where to write reconstructed sources
                         (default: ./source-map-sentinel-output/<host>)
  --keep-sources         Keep reconstructed source files after scan
                         (default: sources retained at --output, JSON/MD reports always written)
  --codenames <list>     Comma-separated internal codename patterns to flag
  --json                 Machine-readable output (print findings JSON to stdout)
  --max-bundles <n>      Cap bundles analyzed (default: 50)
  --timeout <s>          Per-request timeout seconds (default: 15)
  --user-agent <ua>      Default: ${DEFAULT_UA}
  --fail-on <level>      Exit non-zero on severity >= (info|low|medium|high|critical)
  --max-map-size <bytes> Skip source maps above this size (default: 52428800)
  --rate-limit-ms <ms>   Delay between requests (default: 1000)
  --help, -h             Show help
  --version, -v          Show version

Examples:
  $ npx valtik-source-map-sentinel https://app.example.com
  $ npx valtik-source-map-sentinel https://app.example.com --codenames project-hydra,blackbird --fail-on high
  $ npx valtik-source-map-sentinel https://app.example.com --keep-sources --output /tmp/target-analysis

Disclaimer:
  You must have authorization to audit a target. Do not run this
  against a site you do not own or have not been retained to assess.
  Docs: https://valtikstudios.com/blog/claude-code-source-leak-march-2026
`;
}

export async function main(argv = process.argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    console.error(chalk.red(err.message));
    console.error(help());
    process.exit(2);
  }

  if (args.help) {
    console.log(help().trimStart());
    return 0;
  }
  if (args.version) {
    console.log(VERSION);
    return 0;
  }

  const target = args._[0];
  if (!target) {
    console.error(chalk.red("error: missing <url> argument"));
    console.error(help());
    return 2;
  }

  let targetUrl;
  try {
    targetUrl = new URL(target);
  } catch {
    console.error(chalk.red(`error: invalid URL: ${target}`));
    return 2;
  }

  const host = targetUrl.hostname;
  const safeHost = host.replace(/[^A-Za-z0-9.\-]/g, "_");
  const outputDir = path.resolve(
    args.output || path.join(process.cwd(), "source-map-sentinel-output", safeHost)
  );
  const sourcesDir = path.join(outputDir, "reconstructed");
  const hash = crypto.createHash("sha1").update(target + Date.now()).digest("hex").slice(0, 8);
  // keep tmp dir parallel for transient session artifacts (retained only on --keep-sources)
  const tmpRoot = path.join(os.tmpdir(), `source-map-sentinel-${safeHost}-${hash}`);

  printHeader({ targetUrl: target });

  // Step 1: Crawl
  const { bundles, htmlUrls } = await crawl(target, {
    depth: args.depth,
    maxBundles: args.maxBundles,
    timeout: args.timeout,
    userAgent: args.userAgent,
    rateLimitMs: args.rateLimitMs,
    logger: console
  });
  printCrawlStep({ bundles, htmlUrls });

  // Step 2: Detect maps
  const mapResults = await detectMaps(bundles, {
    timeout: args.timeout,
    userAgent: args.userAgent,
    rateLimitMs: args.rateLimitMs,
    maxMapBytes: args.maxMapSize,
    logger: console
  });
  printDetectStep({ mapResults, bundles });

  // Step 3: Reconstruct (only if we have any maps)
  const hits = mapResults.filter((r) => r && r.mapBytes);
  let reconstructed = [];
  if (hits.length) {
    await fs.mkdir(sourcesDir, { recursive: true });
    reconstructed = await reconstruct(hits, { outputDir: sourcesDir, logger: console });
  }
  printReconstructStep({ reconstructed, outputDir: sourcesDir });

  // Step 4: Scan
  let findings = [];
  if (reconstructed.length) {
    const scan = await scanDir(sourcesDir, {
      targetHost: host,
      codenames: args.codenames,
      maxFileBytes: 5 * 1024 * 1024
    });
    findings = scan.findings;
  }

  printFindings({ findings });

  // Report writing
  const generatedAt = new Date().toISOString();
  const counts = countBySeverity(findings);
  const reportMdPath = path.join(outputDir, "report.md");
  const reportJsonPath = path.join(outputDir, "report.json");

  const jsonPayload = {
    tool: "valtik-source-map-sentinel",
    version: VERSION,
    target,
    generatedAt,
    counts,
    bundles,
    mapResults: mapResults.map((r) => r && r.mapBytes ? {
      bundleUrl: r.bundleUrl,
      mapUrl: r.mapUrl,
      size: r.size,
      discovery: r.discovery
    } : r),
    reconstructed: reconstructed.map((r) => ({
      filePath: r.filePath,
      logicalSource: r.logicalSource,
      bundleUrl: r.bundleUrl,
      mapUrl: r.mapUrl,
      bytes: r.bytes
    })),
    findings
  };

  await writeJsonReport({ path: reportJsonPath, payload: jsonPayload });
  await writeMarkdownReport({ path: reportMdPath, payload: jsonPayload });

  // Exit code determination
  const thresholds = ["info", "low", "medium", "high", "critical"];
  let exitCode = 0;
  if (args.failOn && thresholds.includes(args.failOn.toLowerCase())) {
    const threshold = severityRank(args.failOn.toLowerCase());
    const hit = findings.some((f) => severityRank(f.severity) >= threshold);
    if (hit) exitCode = 1;
  }
  if (hits.length > 0 && args.failOn === null) {
    // default: don't fail. Findings without --fail-on are informational.
  }

  printSummary({ counts, mapHits: hits.length, reportPath: reportMdPath, exitCode });

  // Cleanup: remove reconstructed dir unless --keep-sources
  if (!args.keepSources && reconstructed.length) {
    try {
      await fs.rm(sourcesDir, { recursive: true, force: true });
      console.log(chalk.gray(`  Cleaned up ${sourcesDir} (use --keep-sources to retain)`));
    } catch {
      // ignore
    }
  } else if (args.keepSources && reconstructed.length) {
    console.log(chalk.gray(`  Reconstructed sources retained at: ${sourcesDir}`));
    console.log(chalk.gray(`  Delete with: rm -rf ${sourcesDir}`));
  }

  if (args.json) {
    process.stdout.write(JSON.stringify(jsonPayload, null, 2) + "\n");
  }

  // reserved tmpRoot if we want future telemetry; silence lint
  void tmpRoot;

  return exitCode;
}

// Entry
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1].endsWith("cli.js")) {
  main().then((code) => process.exit(code)).catch((err) => {
    console.error(chalk.red("fatal:"), err.stack || err.message);
    process.exit(2);
  });
}
