// src/crawl.js
// Crawl an entry URL and discover JavaScript bundle URLs.
//
// Strategy:
//  1. Fetch the entry HTML.
//  2. Parse all <script src=...>, <link rel="modulepreload" href=...>,
//     <link rel="preload" as="script" href=...> tags.
//  3. Follow same-origin .html / root pages up to `depth` to pick up
//     route-specific chunks that aren't on the landing page.
//  4. Normalize to absolute URLs. De-duplicate. Cap at maxBundles.

import { parse as parseHtml } from "node-html-parser";

export async function crawl(entryUrl, opts) {
  const {
    depth = 2,
    maxBundles = 50,
    timeout = 15,
    userAgent = "valtik-source-map-sentinel/0.1.0",
    rateLimitMs = 1000,
    logger = console
  } = opts || {};

  const entry = new URL(entryUrl);
  const origin = entry.origin;

  const seenPages = new Set();
  const bundleUrls = new Set();
  const htmlUrls = new Set();
  const queue = [{ url: entry.toString(), depth: 0 }];

  while (queue.length > 0) {
    const { url, depth: d } = queue.shift();
    if (seenPages.has(url)) continue;
    seenPages.add(url);

    let html;
    try {
      html = await fetchText(url, { timeout, userAgent });
    } catch (err) {
      logger.warn && logger.warn(`crawl: failed to fetch ${url}: ${err.message}`);
      continue;
    }

    htmlUrls.add(url);

    let root;
    try {
      root = parseHtml(html);
    } catch (err) {
      logger.warn && logger.warn(`crawl: failed to parse HTML from ${url}: ${err.message}`);
      continue;
    }

    // <script src="...">
    for (const el of root.querySelectorAll("script[src]")) {
      const src = el.getAttribute("src");
      const abs = safeAbsolute(src, url);
      if (abs && isSameOrigin(abs, origin) && looksLikeJs(abs)) {
        bundleUrls.add(abs);
      }
    }

    // <link rel="modulepreload" href="..."> and <link rel="preload" as="script">
    for (const el of root.querySelectorAll("link")) {
      const rel = (el.getAttribute("rel") || "").toLowerCase();
      const as = (el.getAttribute("as") || "").toLowerCase();
      if (rel.includes("modulepreload") || (rel.includes("preload") && as === "script")) {
        const href = el.getAttribute("href");
        const abs = safeAbsolute(href, url);
        if (abs && isSameOrigin(abs, origin) && looksLikeJs(abs)) {
          bundleUrls.add(abs);
        }
      }
    }

    if (bundleUrls.size >= maxBundles) break;

    // Follow same-origin links to go deeper
    if (d < depth) {
      for (const el of root.querySelectorAll("a[href]")) {
        const href = el.getAttribute("href");
        const abs = safeAbsolute(href, url);
        if (!abs) continue;
        if (!isSameOrigin(abs, origin)) continue;
        const cleaned = stripFragment(abs);
        if (seenPages.has(cleaned)) continue;
        // skip obvious non-HTML
        if (/\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|woff2?|ttf|zip|pdf|mp4|mp3)(\?|$)/i.test(cleaned)) continue;
        queue.push({ url: cleaned, depth: d + 1 });
      }
    }

    if (rateLimitMs > 0) await sleep(rateLimitMs);
  }

  const bundles = Array.from(bundleUrls).slice(0, maxBundles);
  return { bundles, htmlUrls: Array.from(htmlUrls) };
}

export async function fetchText(url, { timeout = 15, userAgent } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout * 1000);
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": userAgent, "Accept": "text/html,application/javascript,*/*" },
      redirect: "follow",
      signal: ctrl.signal
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  } finally {
    clearTimeout(t);
  }
}

export async function fetchBuffer(url, { timeout = 15, userAgent, maxBytes } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout * 1000);
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": userAgent, "Accept": "*/*" },
      redirect: "follow",
      signal: ctrl.signal
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    if (maxBytes) {
      const len = Number(res.headers.get("content-length") || "0");
      if (len && len > maxBytes) throw new Error(`content-length ${len} > maxBytes ${maxBytes}`);
    }
    const ab = await res.arrayBuffer();
    if (maxBytes && ab.byteLength > maxBytes) {
      throw new Error(`body ${ab.byteLength} > maxBytes ${maxBytes}`);
    }
    return Buffer.from(ab);
  } finally {
    clearTimeout(t);
  }
}

function safeAbsolute(href, base) {
  if (!href) return null;
  try {
    return new URL(href, base).toString();
  } catch {
    return null;
  }
}

function isSameOrigin(u, origin) {
  try {
    return new URL(u).origin === origin;
  } catch {
    return false;
  }
}

function looksLikeJs(url) {
  return /\.(m?js|cjs)(\?|$)/i.test(url);
}

function stripFragment(u) {
  try {
    const x = new URL(u);
    x.hash = "";
    return x.toString();
  } catch {
    return u;
  }
}

export function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}
