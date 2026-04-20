// src/scan.js
// Run the pattern registry over a tree of reconstructed source files.

import fs from "node:fs/promises";
import path from "node:path";
import { buildRegistry, decodeJwtPayload } from "./patterns.js";

/**
 * @param {string} rootDir
 * @param {{ targetHost?: string, codenames?: string[], maxFileBytes?: number }} opts
 * @returns {Promise<{findings: Array, filesScanned: number, bytesScanned: number}>}
 */
export async function scanDir(rootDir, opts = {}) {
  const registry = buildRegistry({
    targetHost: opts.targetHost,
    codenames: opts.codenames || []
  });
  const maxFileBytes = opts.maxFileBytes ?? 5 * 1024 * 1024;
  const findings = [];
  let filesScanned = 0;
  let bytesScanned = 0;

  for await (const filePath of walk(rootDir)) {
    let stat;
    try { stat = await fs.stat(filePath); } catch { continue; }
    if (!stat.isFile()) continue;
    if (stat.size > maxFileBytes) continue;
    if (!isTextExt(filePath)) continue;
    let content;
    try { content = await fs.readFile(filePath, "utf8"); } catch { continue; }
    filesScanned++;
    bytesScanned += content.length;
    const fileFindings = scanString(content, filePath, registry);
    for (const f of fileFindings) findings.push(f);
  }

  return { findings, filesScanned, bytesScanned };
}

export function scanString(content, filePath, registry) {
  const findings = [];
  const matchedIds = new Set();

  for (const pattern of registry) {
    if (!pattern.regex) continue;
    const re = cloneGlobal(pattern.regex);
    let m;
    while ((m = re.exec(content))) {
      const full = m[0];
      // JWT validation for Supabase-style patterns
      if (pattern.meta?.jwt && pattern.meta.requireClaim) {
        const payload = decodeJwtPayload(full);
        if (!payload) continue;
        let ok = true;
        for (const [k, v] of Object.entries(pattern.meta.requireClaim)) {
          if (payload[k] !== v) ok = false;
        }
        if (!ok) continue;
      }
      if (pattern.meta?.skipIfMatched) {
        const skip = pattern.meta.skipIfMatched.some((id) => matchedIds.has(`${filePath}:${id}:${full}`));
        if (skip) continue;
      }
      matchedIds.add(`${filePath}:${pattern.id}:${full}`);

      const { line, col, lineText } = locate(content, m.index);
      findings.push({
        patternId: pattern.id,
        category: pattern.category,
        severity: pattern.severity,
        name: pattern.name,
        impact: pattern.impact,
        fix: pattern.fix,
        filePath,
        line,
        col,
        evidence: truncate(full, 160),
        context: truncate(lineText.trim(), 240)
      });

      if (!re.global) break;
    }
  }

  return dedupe(findings);
}

function dedupe(findings) {
  const seen = new Map();
  for (const f of findings) {
    const k = `${f.patternId}|${f.filePath}|${f.line}|${f.evidence}`;
    if (!seen.has(k)) seen.set(k, f);
  }
  return Array.from(seen.values());
}

function cloneGlobal(re) {
  let flags = re.flags;
  if (!flags.includes("g")) flags += "g";
  return new RegExp(re.source, flags);
}

function locate(content, index) {
  const before = content.slice(0, index);
  const line = before.split("\n").length;
  const col = before.length - before.lastIndexOf("\n");
  const lineStart = before.lastIndexOf("\n") + 1;
  const lineEnd = content.indexOf("\n", index);
  const lineText = content.slice(lineStart, lineEnd === -1 ? content.length : lineEnd);
  return { line, col, lineText };
}

function truncate(s, n) {
  s = String(s);
  return s.length > n ? s.slice(0, n) + "...(truncated)" : s;
}

async function* walk(dir) {
  let entries;
  try { entries = await fs.readdir(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      yield* walk(p);
    } else {
      yield p;
    }
  }
}

const TEXT_EXT = new Set([
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
  ".json", ".map",
  ".css", ".scss", ".sass", ".less",
  ".html", ".svg", ".vue", ".svelte",
  ".md", ".txt", ".yaml", ".yml", ".toml", ".ini",
  ".env", ".sh"
]);

function isTextExt(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === "") return true; // e.g. "unknown" files from reconstruct
  return TEXT_EXT.has(ext);
}
