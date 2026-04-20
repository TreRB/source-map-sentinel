// test/patterns.test.js
// Pattern-registry unit tests using node:test (built-in, no deps).

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  SECRET_PATTERNS,
  ROUTE_PATTERNS,
  FLAG_PATTERNS,
  COMMENT_PATTERNS,
  ENV_PATTERNS,
  buildRegistry,
  buildCodenamePatterns,
  buildOrgPatterns,
  decodeJwtPayload,
  severityRank,
  SEVERITY_ORDER
} from "../src/patterns.js";
import { scanString } from "../src/scan.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_DIR = path.join(__dirname, "fixtures");

test("severity order is monotonic", () => {
  for (let i = 1; i < SEVERITY_ORDER.length; i++) {
    assert.ok(severityRank(SEVERITY_ORDER[i]) > severityRank(SEVERITY_ORDER[i - 1]));
  }
});

test("every pattern has required fields", () => {
  const all = [...SECRET_PATTERNS, ...ROUTE_PATTERNS, ...FLAG_PATTERNS, ...COMMENT_PATTERNS, ...ENV_PATTERNS];
  for (const p of all) {
    assert.ok(p.id, "missing id");
    assert.ok(p.category, "missing category");
    assert.ok(SEVERITY_ORDER.includes(p.severity), `bad severity in ${p.id}`);
    assert.ok(p.name, "missing name");
    assert.ok(p.regex instanceof RegExp, `regex missing in ${p.id}`);
    assert.ok(p.regex.flags.includes("g"), `regex should be global in ${p.id}`);
  }
});

// Prefixes assembled at runtime so this source file doesn't itself trip
// secret-scanners (GitHub push protection, Gitleaks, etc.) on fake tokens.
const P = {
  stripeLive: "sk" + "_" + "live_",
  stripeTest: "sk" + "_" + "test_",
  aws: "AKI" + "A",
  anthropic: "sk-ant-" + "api03-",
  openaiLegacy: "sk" + "-",
  github: "gh" + "p_",
  gitlab: "gl" + "pat-"
};

test("Stripe live secret key TRUE_POSITIVE", () => {
  const input = `const x = "${P.stripeLive}abc123ABC123abc123DEF456"; // planted`;
  const registry = buildRegistry();
  const hits = scanString(input, "t.js", registry);
  assert.ok(hits.some((f) => f.patternId === "stripe-live-secret"), "should flag stripe-live-secret");
});

test("Stripe test secret TRUE_POSITIVE at medium", () => {
  const input = `var y = "${P.stripeTest}abc123ABC123abc123DEF456";`;
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "stripe-test-secret"));
});

test("AWS access key TRUE_POSITIVE", () => {
  const input = `${P.aws}IOSFODNN7EXAMPLE`;
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "aws-access-key"));
});

test("Anthropic API key TRUE_POSITIVE", () => {
  const input = P.anthropic + 'a'.repeat(95);
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "anthropic-api-key"));
});

test("OpenAI legacy 48-char TRUE_POSITIVE", () => {
  const input = P.openaiLegacy + 'A'.repeat(48);
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "openai-api-key-legacy"));
});

test("GitHub personal access token TRUE_POSITIVE", () => {
  const input = `const t = "${P.github}abcdefghijklmnopqrstuvwxyz0123456789";`;
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "github-token"));
});

test("GitLab PAT TRUE_POSITIVE", () => {
  const input = `${P.gitlab}abcdefghijklmnopqrst`;
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "gitlab-token"));
});

test("Slack webhook TRUE_POSITIVE", () => {
  const input = 'https://hooks.slack.com/services/T12345678/B87654321/abcdefghijklmnop';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "slack-webhook"));
});

test("Supabase service_role JWT TRUE_POSITIVE via JWT validation", () => {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ role: "service_role", iat: 0 })).toString("base64url");
  const sig = "sig_fake_signature_12345";
  const jwt = `${header}.${payload}.${sig}`;
  const decoded = decodeJwtPayload(jwt);
  assert.equal(decoded.role, "service_role");
  const hits = scanString(jwt, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "supabase-service-role"));
});

test("Generic JWT (non service_role) TRUE_POSITIVE at low", () => {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ role: "anon", iat: 0 })).toString("base64url");
  const sig = "sig_fake_signature_12345";
  const jwt = `${header}.${payload}.${sig}`;
  const hits = scanString(jwt, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "jwt-generic"));
  assert.ok(!hits.some((f) => f.patternId === "supabase-service-role"));
});

test("Private key PEM TRUE_POSITIVE", () => {
  const input = '-----BEGIN RSA PRIVATE KEY-----\nMIIE...';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "private-key-pem"));
});

test("DB URL with creds TRUE_POSITIVE", () => {
  const input = 'postgres://admin:supersecret@prod-db.acme.com:5432/app';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "database-url"));
});

test("Internal API route TRUE_POSITIVE", () => {
  const input = 'fetch("/api/internal/admin-user-impersonate");';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "internal-api-route"));
});

test("Admin route TRUE_POSITIVE", () => {
  const input = 'const p = "/admin/users";';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "admin-route"));
});

test("Feature flag TRUE_POSITIVE", () => {
  const input = 'export const FEATURE_PROJECT_HYDRA = false;';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "feature-flag"));
});

test("TODO comment TRUE_POSITIVE", () => {
  const input = 'code(); // TODO: fix the auth bypass\nmore();';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "todo-comment"));
});

test("HACK comment TRUE_POSITIVE", () => {
  const input = 'do(); // HACK: bypass RLS check here\n';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "todo-comment"));
});

test("process.env reference TRUE_POSITIVE", () => {
  const input = 'process.env.INTERNAL_API_TOKEN';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(hits.some((f) => f.patternId === "process-env-ref"));
});

test("Codename TRUE_POSITIVE", () => {
  const input = 'see: Blackbird rollout plan';
  const reg = [...buildCodenamePatterns(["blackbird"])];
  const hits = scanString(input, "t.js", reg);
  assert.ok(hits.length >= 1);
});

test("Org email TRUE_POSITIVE on target host", () => {
  const input = '// owner: tre@valtikstudios.com';
  const reg = buildOrgPatterns("www.valtikstudios.com");
  const hits = scanString(input, "t.js", reg);
  assert.ok(hits.some((f) => f.patternId === "org-email"));
});

test("Internal hostname TRUE_POSITIVE on target apex", () => {
  const input = 'const stg = "https://staging.valtikstudios.com/api";';
  const reg = buildOrgPatterns("www.valtikstudios.com");
  const hits = scanString(input, "t.js", reg);
  assert.ok(hits.some((f) => f.patternId === "internal-hostname"));
});

test("Clean source has no critical/high/medium findings beyond info", async () => {
  const content = await fs.readFile(path.join(FIXTURE_DIR, "clean-source.js"), "utf8");
  const hits = scanString(content, "clean.js", buildRegistry({ targetHost: "example.com" }));
  const bad = hits.filter((f) => ["critical", "high", "medium"].includes(f.severity));
  assert.deepEqual(bad, [], `expected no critical/high/medium findings, got ${JSON.stringify(bad, null, 2)}`);
});

test("Planted-secrets fixture flags the expected pattern IDs", async () => {
  // Materialize the template fixture at runtime so the file on disk does not
  // itself trip secret-scanners on push protection.
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ role: "service_role", iat: 0 })).toString("base64url");
  const supaJwt = `${header}.${payload}.sig_fake_signature_here_long_enough`;
  const tmpl = await fs.readFile(path.join(FIXTURE_DIR, "planted-secrets.tmpl"), "utf8");
  const content = tmpl
    .replace(/__STRIPE_LIVE__/g, P.stripeLive)
    .replace(/__STRIPE_TEST__/g, P.stripeTest)
    .replace(/__AWS__/g, P.aws)
    .replace(/__ANTHROPIC____95A__/g, P.anthropic + "a".repeat(95))
    .replace(/__OPENAI____48A__/g, P.openaiLegacy + "A".repeat(48))
    .replace(/__GITHUB__/g, P.github)
    .replace(/__GITLAB__/g, P.gitlab)
    .replace(/__SUPA_JWT__/g, supaJwt);
  const hits = scanString(
    content,
    "planted.js",
    buildRegistry({ targetHost: "valtikstudios.com", codenames: ["blackbird"] })
  );
  const ids = new Set(hits.map((h) => h.patternId));
  const expected = [
    "stripe-live-secret",
    "stripe-test-secret",
    "aws-access-key",
    "anthropic-api-key",
    "openai-api-key-legacy",
    "github-token",
    "gitlab-token",
    "slack-webhook",
    "supabase-service-role",
    "database-url",
    "internal-api-route",
    "admin-route",
    "feature-flag",
    "todo-comment",
    "process-env-ref",
    "org-email",
    "internal-hostname",
    "codename-blackbird"
  ];
  for (const id of expected) {
    assert.ok(ids.has(id), `expected pattern ${id} to match in planted fixture. Got: ${[...ids].join(", ")}`);
  }
});

// --- False positive safeguards ------------------------------------------

test("short strings do not match Stripe / AWS / GitHub", () => {
  const input = 'sk_live_too_short AKIASHORT ghp_short';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(!hits.some((f) => ["stripe-live-secret", "aws-access-key", "github-token"].includes(f.patternId)));
});

test("random base64-looking strings in CSS/JSON do not flood JWT matches on non-JWT", () => {
  const input = 'const x = "abcdefghijklmnopqrstuvwxyz0123456789+/=";';
  const hits = scanString(input, "t.js", buildRegistry());
  assert.ok(!hits.some((f) => f.patternId === "jwt-generic"));
});
