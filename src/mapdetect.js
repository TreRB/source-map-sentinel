// src/mapdetect.js
// For each bundle URL, discover the associated source map by either:
//   1. Reading the `//# sourceMappingURL=...` comment at the tail of the bundle
//   2. Probing common conventional paths: <bundle>.map, <bundle-without-.js>.map,
//      or inline data URIs.

import { fetchBuffer, sleep } from "./crawl.js";

const SOURCE_MAPPING_RE = /\/[\/*][#@]\s*sourceMappingURL=([^\s*]+)/g;
const MAX_TAIL_BYTES = 4096; // source map comment is normally within the last ~2KB

/**
 * @param {string[]} bundleUrls
 * @returns {Promise<Array<{bundleUrl:string, mapUrl:string, mapBytes:Buffer, size:number} | {bundleUrl:string, error:string}>>}
 */
export async function detectMaps(bundleUrls, opts = {}) {
  const {
    timeout = 15,
    userAgent = "valtik-source-map-sentinel/0.1.0",
    rateLimitMs = 1000,
    maxMapBytes = 50 * 1024 * 1024,
    logger = console
  } = opts;

  const results = [];

  for (const bundleUrl of bundleUrls) {
    try {
      const r = await detectOne(bundleUrl, { timeout, userAgent, maxMapBytes, logger });
      if (r) results.push(r);
    } catch (err) {
      results.push({ bundleUrl, error: err.message });
    }
    if (rateLimitMs > 0) await sleep(rateLimitMs);
  }

  return results;
}

async function detectOne(bundleUrl, { timeout, userAgent, maxMapBytes, logger }) {
  let bundleBuf;
  try {
    bundleBuf = await fetchBuffer(bundleUrl, { timeout, userAgent });
  } catch (err) {
    return { bundleUrl, error: `bundle fetch: ${err.message}` };
  }

  const bundleText = bundleBuf.toString("utf8");
  const tail = bundleText.slice(Math.max(0, bundleText.length - MAX_TAIL_BYTES));

  // Strategy 1: explicit sourceMappingURL comment
  const commentUrl = extractSourceMappingUrl(tail);
  const candidates = new Set();
  if (commentUrl) {
    if (commentUrl.startsWith("data:")) {
      // inline source map
      const inline = parseDataUriSourceMap(commentUrl);
      if (inline) {
        return {
          bundleUrl,
          mapUrl: `${bundleUrl} (inline data URI)`,
          mapBytes: inline,
          size: inline.length,
          discovery: "inline-data-uri"
        };
      }
    } else {
      try {
        candidates.add(new URL(commentUrl, bundleUrl).toString());
      } catch {
        // ignored
      }
    }
  }

  // Strategy 2: probe conventional paths
  for (const c of conventionalCandidates(bundleUrl)) candidates.add(c);

  for (const candidate of candidates) {
    try {
      const mapBuf = await fetchBuffer(candidate, { timeout, userAgent, maxBytes: maxMapBytes });
      if (looksLikeSourceMap(mapBuf)) {
        return {
          bundleUrl,
          mapUrl: candidate,
          mapBytes: mapBuf,
          size: mapBuf.length,
          discovery: commentUrl && candidate.endsWith(commentUrl) ? "comment" : "probe"
        };
      }
    } catch (err) {
      // try next
    }
  }

  return null;
}

function extractSourceMappingUrl(text) {
  SOURCE_MAPPING_RE.lastIndex = 0;
  let m;
  let last = null;
  while ((m = SOURCE_MAPPING_RE.exec(text))) last = m[1];
  return last;
}

function conventionalCandidates(bundleUrl) {
  const out = [];
  // Strip query string for construction; re-apply base below.
  const u = new URL(bundleUrl);
  const base = u.origin + u.pathname;
  out.push(base + ".map");
  if (base.endsWith(".js")) {
    out.push(base.slice(0, -3) + ".js.map");
    out.push(base.slice(0, -3) + ".map");
  }
  if (base.endsWith(".mjs")) {
    out.push(base.slice(0, -4) + ".mjs.map");
    out.push(base.slice(0, -4) + ".map");
  }
  // common deployment conventions
  out.push(base + ".map.js"); // rare but seen
  return out;
}

function looksLikeSourceMap(buf) {
  if (!buf || buf.length < 10) return false;
  const head = buf.slice(0, Math.min(buf.length, 4096)).toString("utf8");
  // Source maps are JSON with "version":3 and either "sources" or "mappings".
  if (!head.includes('"version"')) return false;
  if (!head.includes('"mappings"') && !head.includes('"sources"')) return false;
  return true;
}

function parseDataUriSourceMap(uri) {
  // data:application/json;base64,<payload>  or  data:application/json;charset=utf-8;base64,<payload>
  const m = /^data:[^,]+,(.*)$/s.exec(uri);
  if (!m) return null;
  const payload = m[1];
  const isBase64 = /;base64/.test(uri);
  try {
    const buf = isBase64
      ? Buffer.from(payload, "base64")
      : Buffer.from(decodeURIComponent(payload), "utf8");
    return looksLikeSourceMap(buf) ? buf : null;
  } catch {
    return null;
  }
}
