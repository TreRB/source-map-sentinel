// src/report.js
// Render the final report to terminal, JSON, and Markdown.

import fs from "node:fs/promises";
import path from "node:path";
import chalk from "chalk";
import Table from "cli-table3";
import { severityRank } from "./patterns.js";

const SEV_COLOR = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.cyan,
  info: chalk.gray
};

export function printHeader({ targetUrl, logger = console }) {
  logger.log("");
  logger.log(chalk.bold("SOURCE MAP SENTINEL") + "  target: " + chalk.underline(targetUrl));
  logger.log("");
}

export function printCrawlStep({ bundles, htmlUrls, logger = console }) {
  logger.log(chalk.bold("  Step 1: Crawl"));
  logger.log(`    Discovered ${chalk.bold(bundles.length)} JavaScript bundle${bundles.length === 1 ? "" : "s"} across ${htmlUrls.length} page${htmlUrls.length === 1 ? "" : "s"}`);
  logger.log("");
}

export function printDetectStep({ mapResults, bundles, logger = console }) {
  const hits = mapResults.filter((r) => r && r.mapBytes);
  const pct = bundles.length ? Math.round((hits.length / bundles.length) * 100) : 0;
  logger.log(chalk.bold("  Step 2: Source Map Discovery"));
  if (hits.length === 0) {
    logger.log(chalk.green(`    No exposed source maps detected across ${bundles.length} bundle${bundles.length === 1 ? "" : "s"}.`));
  } else {
    logger.log(`    Found ${chalk.bold(hits.length)} exposed source map${hits.length === 1 ? "" : "s"} (${pct}% of JS bundles):`);
    const toShow = hits.slice(0, 5);
    for (const h of toShow) {
      logger.log(`      ${h.mapUrl} (${formatBytes(h.size)})`);
    }
    if (hits.length > toShow.length) {
      logger.log(`      ... +${hits.length - toShow.length} more`);
    }
  }
  logger.log("");
}

export function printReconstructStep({ reconstructed, outputDir, logger = console }) {
  logger.log(chalk.bold("  Step 3: Reconstruction"));
  logger.log(`    Reconstructed ${chalk.bold(reconstructed.length)} original source file${reconstructed.length === 1 ? "" : "s"} to ${outputDir}/`);
  logger.log("");
}

export function printFindings({ findings, logger = console }) {
  logger.log(chalk.bold("  Step 4: Finding Analysis"));
  logger.log("");
  if (findings.length === 0) {
    logger.log(chalk.green("    No findings flagged."));
    logger.log("");
    return;
  }
  // Sort: severity desc, then category, then filename
  const sorted = [...findings].sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity) ||
              a.category.localeCompare(b.category) ||
              a.filePath.localeCompare(b.filePath)
  );
  // Cap per-category printed
  const PER_CAT_CAP = 10;
  const perCat = {};
  for (const f of sorted) {
    perCat[f.category] = (perCat[f.category] || 0) + 1;
    if (perCat[f.category] > PER_CAT_CAP) continue;
    const label = (SEV_COLOR[f.severity] || ((s) => s))(`[${f.severity.toUpperCase()}]`);
    logger.log(`  ${label}  ${chalk.bold(f.name)}`);
    logger.log(`              ${relOrAbs(f.filePath)}:${f.line}`);
    if (f.context && f.context !== f.evidence) {
      logger.log(`              Evidence (truncated): ${f.context}`);
    } else {
      logger.log(`              Evidence: ${f.evidence}`);
    }
    if (f.impact) logger.log(`              Impact: ${f.impact}`);
    if (f.fix) logger.log(`              Fix: ${f.fix}`);
    logger.log("");
  }
  // report per-category overflows
  for (const [cat, n] of Object.entries(perCat)) {
    if (n > PER_CAT_CAP) {
      logger.log(chalk.gray(`    ... +${n - PER_CAT_CAP} more ${cat} findings (see report.md / --json for full list)`));
    }
  }
}

export function printSummary({ counts, mapHits, reportPath, logger = console, exitCode }) {
  logger.log(chalk.bold("  Summary"));
  if (mapHits > 0) {
    logger.log(`    ${chalk.red(mapHits + " source map" + (mapHits === 1 ? "" : "s") + " exposed")} (fix: set productionBrowserSourceMaps: false / strip .map from publish)`);
  }
  const parts = [];
  for (const sev of ["critical", "high", "medium", "low", "info"]) {
    const n = counts[sev] || 0;
    if (n > 0) parts.push(`${n} ${sev}`);
  }
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  logger.log(`    ${parts.join(", ") || "0 findings"} = ${total} finding${total === 1 ? "" : "s"} total`);
  if (reportPath) logger.log(`    Full report: ${reportPath}`);
  logger.log("");
  logger.log(chalk.gray("  Docs: https://valtikstudios.com/blog/claude-code-source-leak-march-2026"));
  logger.log(chalk.gray(`  Exit: ${exitCode}`));
  logger.log("");
}

export function countBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

export async function writeJsonReport({ path: p, payload }) {
  await fs.mkdir(path.dirname(p), { recursive: true });
  await fs.writeFile(p, JSON.stringify(payload, null, 2), "utf8");
}

export async function writeMarkdownReport({ path: p, payload }) {
  const { target, generatedAt, counts, mapResults, bundles, findings, reconstructed } = payload;
  const lines = [];
  lines.push(`# Source Map Sentinel report`);
  lines.push("");
  lines.push(`- **Target:** ${target}`);
  lines.push(`- **Generated:** ${generatedAt}`);
  lines.push(`- **Bundles discovered:** ${bundles.length}`);
  lines.push(`- **Source maps exposed:** ${mapResults.filter((m) => m && m.mapBytes).length}`);
  lines.push(`- **Reconstructed files:** ${reconstructed.length}`);
  lines.push(`- **Findings:** ${Object.entries(counts).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s}`).join(", ") || "none"}`);
  lines.push("");
  lines.push(`## Exposed source maps`);
  const hits = mapResults.filter((m) => m && m.mapBytes);
  if (hits.length === 0) {
    lines.push("");
    lines.push("None. Congrats.");
  } else {
    lines.push("");
    lines.push("| Bundle URL | Source map URL | Bytes | Discovery |");
    lines.push("|---|---|---|---|");
    for (const h of hits) {
      lines.push(`| ${h.bundleUrl} | ${h.mapUrl} | ${h.size} | ${h.discovery || ""} |`);
    }
  }
  lines.push("");
  lines.push(`## Findings`);
  lines.push("");
  if (!findings.length) {
    lines.push("None.");
  } else {
    const grouped = new Map();
    for (const f of findings) {
      if (!grouped.has(f.severity)) grouped.set(f.severity, []);
      grouped.get(f.severity).push(f);
    }
    for (const sev of ["critical", "high", "medium", "low", "info"]) {
      const fs_ = grouped.get(sev);
      if (!fs_ || !fs_.length) continue;
      lines.push(`### ${sev.toUpperCase()} (${fs_.length})`);
      lines.push("");
      for (const f of fs_) {
        lines.push(`- **${f.name}** (pattern \`${f.patternId}\`)`);
        lines.push(`  - File: \`${f.filePath}:${f.line}\``);
        lines.push(`  - Evidence: \`${f.evidence.replace(/`/g, "\u200b`")}\``);
        if (f.impact) lines.push(`  - Impact: ${f.impact}`);
        if (f.fix) lines.push(`  - Fix: ${f.fix}`);
      }
      lines.push("");
    }
  }
  lines.push(`## How to fix the source-map exposure itself`);
  lines.push("");
  lines.push("- Webpack/Next.js: set \`productionBrowserSourceMaps: false\` in \`next.config.js\` or do not ship \`.map\` files.");
  lines.push("- Vite: \`build.sourcemap: 'hidden'\` or \`false\` for production builds.");
  lines.push("- Bun/esbuild: do not include \`.map\` files in your publish step. Use \`.npmignore\` or the \`files\` field in \`package.json\`.");
  lines.push("- Any stack: add a pre-publish CI check that fails on any \`.map\` file larger than 1 MB in the final artifact.");
  lines.push("");
  lines.push(`## Reference`);
  lines.push("");
  lines.push(`- [Claude Code source-map leak, March 2026](https://valtikstudios.com/blog/claude-code-source-leak-march-2026) — why this tool exists`);
  await fs.mkdir(path.dirname(p), { recursive: true });
  await fs.writeFile(p, lines.join("\n"), "utf8");
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function relOrAbs(p) {
  const cwd = process.cwd();
  if (p.startsWith(cwd)) return path.relative(cwd, p);
  return p;
}
