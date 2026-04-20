# valtik-source-map-sentinel

Detect exposed source maps on a production website, reconstruct the original
source files, and grep them for leaked secrets, internal routes, unreleased
feature flags, and design-intent comments.

Built in response to the [March 2026 Claude Code source-map leak](https://valtikstudios.com/blog/claude-code-source-leak-march-2026)
— where Anthropic shipped a 59.8 MB `.map` file to the public npm registry and
gave the world their TypeScript for three hours. If Anthropic can do it, so
can your customers. This tool audits for it.

> `npx valtik-source-map-sentinel https://your-target.example.com`

## What it does

1. **Crawl** the target site to a configurable depth (default: 2).
2. **Discover** JavaScript bundles via `<script src>`, `<link rel="modulepreload">`,
   and `<link rel="preload" as="script">`.
3. **Detect** source maps for every bundle by:
   - reading the `//# sourceMappingURL=...` comment at the tail of the bundle
   - probing `.map`, `.js.map`, and inline `data:` URIs
4. **Reconstruct** original source files using the official `source-map` library.
5. **Scan** the reconstructed source with a curated pattern registry:
   - Secrets (Stripe live/test, AWS, Anthropic, OpenAI, GitHub, GitLab, Slack,
     SendGrid, Twilio, Mailgun, Clerk, Supabase service-role JWTs, PEM private
     keys, DB connection strings with creds)
   - Internal API routes (`/api/internal/*`, `/_internal/*`, `/admin/*`, debug
     and GraphQL endpoints)
   - Feature flags (`FEATURE_*`, `ENABLE_*`, `BETA_*`, `EXPERIMENTAL_*`,
     LaunchDarkly variation calls)
   - TODO / HACK / FIXME / XXX comments (design-intent leaks)
   - `process.env.<VAR>` and `import.meta.env.<VAR>` references
   - PII scoped to the target's apex domain (org email addresses, internal
     hostnames like `staging.`, `internal.`, `vpn.`)
   - User-supplied internal codenames via `--codenames`
6. **Report** to terminal, `report.json`, and `report.md` under
   `./source-map-sentinel-output/<hostname>/`.

## Install

Run without installing:

```bash
npx valtik-source-map-sentinel https://app.example.com
```

Or install globally:

```bash
npm install -g valtik-source-map-sentinel
source-map-sentinel https://app.example.com
```

Requires Node 20+.

## Usage

```text
Usage: valtik-source-map-sentinel <url> [options]

Options:
  --depth <n>            Crawl depth (default: 2)
  --output <dir>         Where to write reports + reconstructed sources
                         (default: ./source-map-sentinel-output/<host>)
  --keep-sources         Keep reconstructed source files after scan
  --codenames <list>     Comma-separated internal codenames to flag
  --json                 Print a machine-readable JSON report to stdout
  --max-bundles <n>      Cap bundles analyzed (default: 50)
  --timeout <s>          Per-request timeout seconds (default: 15)
  --user-agent <ua>      Default: valtik-source-map-sentinel/0.1.0
  --fail-on <level>      Exit 1 on severity >= (info|low|medium|high|critical)
  --max-map-size <bytes> Skip source maps above this size (default: 52428800)
  --rate-limit-ms <ms>   Delay between requests (default: 1000)
  --help                 Show help
  --version              Show version
```

### Examples

```bash
# Baseline audit of an app
npx valtik-source-map-sentinel https://app.example.com

# With codenames + fail the build on any high+ finding (useful in CI)
npx valtik-source-map-sentinel https://app.example.com \
  --codenames project-hydra,blackbird \
  --fail-on high

# Keep the reconstructed source tree for manual review
npx valtik-source-map-sentinel https://app.example.com \
  --keep-sources \
  --output /tmp/target-analysis
```

## Example output

```
SOURCE MAP SENTINEL  target: https://app.example.com

  Step 1: Crawl
    Discovered 47 JavaScript bundles across 12 pages

  Step 2: Source Map Discovery
    Found 34 exposed source maps (72% of JS bundles):
      https://app.example.com/_next/static/chunks/main-abc.js.map (4.2 MB)
      https://app.example.com/_next/static/chunks/pages-xyz.js.map (1.8 MB)
      ... +32 more

  Step 3: Reconstruction
    Reconstructed 211 original source files

  Step 4: Finding Analysis

  [CRITICAL]  Stripe live secret key
              src/lib/payments.ts:42
              Evidence: sk_live_...REDACTED
              Impact: Live Stripe secret key exposed in client bundle...
              Fix: Rotate in Stripe dashboard immediately...

  [HIGH]      Internal API route
              src/lib/admin.ts:88
              Evidence: "/api/internal/admin-user-impersonate"
              Impact: Exposes existence + parameter shape of a privileged API.

  ...

  Summary
    34 source maps exposed (fix: set productionBrowserSourceMaps: false)
    1 critical, 4 high, 7 medium, 23 info = 35 findings total
    Full report: ./source-map-sentinel-output/app-example-com/report.md

  Docs: https://valtikstudios.com/blog/claude-code-source-leak-march-2026
```

## How to fix the source-map exposure itself

- **Next.js / Webpack:** set `productionBrowserSourceMaps: false` in
  `next.config.js`.
- **Vite / Rollup:** `build.sourcemap: 'hidden'` or `false`.
- **Bun / esbuild:** do not include `.map` in the published artifact. Use
  `.npmignore` or the `"files"` array in `package.json`.
- **Any stack:** add a pre-publish CI step that fails on any `.map` file in
  the tarball larger than 1 MB. Run `npm pack && tar tzf *.tgz | grep .map$`
  before every release.

## Responsible use

You must have authorization to audit a target. Do not run this against a site
you do not own or have not been retained to assess. This tool only performs
read-only GETs, but the reconstructed source is the target's intellectual
property. Treat the output accordingly.

## Development

```bash
git clone https://github.com/TreRB/source-map-sentinel.git
cd source-map-sentinel
npm install
npm test
node src/cli.js https://your-test-target.example.com
```

## Why this exists

From the blog post:

> Two major Anthropic incidents in one week (the Mythos datastore leak on
> March 26, then the Claude Code source leak on March 31) underline a
> consistent finding across SaaS security work: AI companies are ship-focused
> engineering orgs with relatively thin production security operations.

The default answer to "do we leak source?" should be a cron'd audit, not a
weekend incident. That's this tool.

Read the full write-up: <https://valtikstudios.com/blog/claude-code-source-leak-march-2026>

More tools: <https://valtikstudios.com/open-source>

## License

MIT © 2026 Valtik Studios LLC
