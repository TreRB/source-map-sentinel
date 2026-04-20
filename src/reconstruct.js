// src/reconstruct.js
// Reconstruct original source files from a source map, writing them to disk.

import fs from "node:fs/promises";
import path from "node:path";
import zlib from "node:zlib";
import { SourceMapConsumer } from "source-map";

/**
 * @param {Array<{bundleUrl, mapUrl, mapBytes, size}>} mapResults
 * @param {{ outputDir: string, logger?: Console }} opts
 * @returns {Promise<Array<{filePath, logicalSource, bundleUrl, mapUrl, bytes}>>}
 */
export async function reconstruct(mapResults, { outputDir, logger = console }) {
  await fs.mkdir(outputDir, { recursive: true });
  const produced = [];
  const seen = new Set();

  for (const r of mapResults) {
    if (!r || !r.mapBytes) continue;
    let mapJson;
    try {
      mapJson = await decodeMaybeGzip(r.mapBytes);
    } catch (err) {
      logger.warn && logger.warn(`reconstruct: failed to decode ${r.mapUrl}: ${err.message}`);
      continue;
    }

    let consumer;
    try {
      consumer = await new SourceMapConsumer(mapJson);
    } catch (err) {
      // Some maps have sections (index source maps) -- source-map library handles those too
      logger.warn && logger.warn(`reconstruct: SourceMapConsumer failed on ${r.mapUrl}: ${err.message}`);
      continue;
    }

    try {
      // Prefer sourcesContent when present -- most reliable
      const sources = mapJson.sources || [];
      const sourcesContent = mapJson.sourcesContent || [];

      for (let i = 0; i < sources.length; i++) {
        const src = sources[i];
        const content = sourcesContent[i];
        if (!content) continue;
        const rel = sanitizeSourcePath(src);
        const dest = path.join(outputDir, rel);
        if (seen.has(dest)) continue;
        seen.add(dest);
        await fs.mkdir(path.dirname(dest), { recursive: true });
        await fs.writeFile(dest, content, "utf8");
        produced.push({
          filePath: dest,
          logicalSource: src,
          bundleUrl: r.bundleUrl,
          mapUrl: r.mapUrl,
          bytes: Buffer.byteLength(content, "utf8")
        });
      }

      // Fallback: if we had no sourcesContent, use consumer.sourceContentFor
      if (!sourcesContent.length) {
        for (const src of sources) {
          const content = consumer.sourceContentFor(src, true);
          if (!content) continue;
          const rel = sanitizeSourcePath(src);
          const dest = path.join(outputDir, rel);
          if (seen.has(dest)) continue;
          seen.add(dest);
          await fs.mkdir(path.dirname(dest), { recursive: true });
          await fs.writeFile(dest, content, "utf8");
          produced.push({
            filePath: dest,
            logicalSource: src,
            bundleUrl: r.bundleUrl,
            mapUrl: r.mapUrl,
            bytes: Buffer.byteLength(content, "utf8")
          });
        }
      }
    } finally {
      consumer.destroy && consumer.destroy();
    }
  }

  return produced;
}

async function decodeMaybeGzip(buf) {
  if (buf[0] === 0x1f && buf[1] === 0x8b) {
    const unz = zlib.gunzipSync(buf);
    return JSON.parse(unz.toString("utf8"));
  }
  return JSON.parse(buf.toString("utf8"));
}

/**
 * Turn a logical source path like "webpack:///./src/components/Foo.tsx"
 * or "../src/Foo.tsx" into a safe relative path inside the output dir.
 */
export function sanitizeSourcePath(src) {
  if (!src) return "unknown.txt";
  let s = String(src);
  // Strip common scheme prefixes emitted by bundlers
  s = s.replace(/^webpack:\/\/[^/]*\//, "");
  s = s.replace(/^webpack-internal:\/\/\/?/, "webpack-internal/");
  s = s.replace(/^rollup:\/\/\//, "");
  s = s.replace(/^file:\/\/\//, "");
  s = s.replace(/^https?:\/\//, "ext/");
  // Remove leading ./ ../ and absolute slashes
  s = s.replace(/^(\.\.\/|\.\/)+/, "");
  s = s.replace(/^\/+/, "");
  // Defang parent directory traversal
  s = s.split("/").filter((p) => p && p !== "..").join("/");
  // Drop control chars, keep it filesystem-safe
  s = s.replace(/[^A-Za-z0-9._\-\/@+]/g, "_");
  if (!s) s = "unknown.txt";
  return s;
}
