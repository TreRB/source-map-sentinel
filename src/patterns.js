// src/patterns.js
// Pattern registry for source-map-sentinel.
// Each entry is self-describing so the registry can grow without code changes.
//
// Severity scale: critical > high > medium > low > info
//
// Shape of a pattern:
//   {
//     id: "stripe-live-secret",
//     category: "secret",
//     severity: "critical",
//     name: "Stripe live secret key",
//     regex: /.../,
//     impact: "...",
//     fix: "..."
//   }

export const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"];

export function severityRank(sev) {
  const i = SEVERITY_ORDER.indexOf(sev);
  return i === -1 ? 0 : i;
}

// --- Secret patterns -----------------------------------------------------
// Curated. False positives kill trust in this kind of tool.
// Where possible, anchored to distinctive prefixes.

export const SECRET_PATTERNS = [
  {
    id: "stripe-live-secret",
    category: "secret",
    severity: "critical",
    name: "Stripe live secret key",
    regex: /\bsk_live_[0-9a-zA-Z]{24,}\b/g,
    impact: "Live Stripe secret key exposed in client bundle via source map. Attackers can create charges, refunds, and view customer data on the client's Stripe account.",
    fix: "Rotate the key immediately in Stripe dashboard. Move to server-only env. Do not ship source maps to production."
  },
  {
    id: "stripe-live-restricted",
    category: "secret",
    severity: "critical",
    name: "Stripe live restricted key",
    regex: /\brk_live_[0-9a-zA-Z]{24,}\b/g,
    impact: "Live Stripe restricted key exposed in client bundle. Capabilities depend on scopes but treat as privileged.",
    fix: "Rotate in Stripe dashboard, revisit scopes, move to server-only env."
  },
  {
    id: "stripe-test-secret",
    category: "secret",
    severity: "medium",
    name: "Stripe test secret key",
    regex: /\bsk_test_[0-9a-zA-Z]{24,}\b/g,
    impact: "Stripe test secret key exposed. Lower risk (test mode) but still leaks infrastructure and a key that should be server-only.",
    fix: "Rotate and move to server-only env."
  },
  {
    id: "aws-access-key",
    category: "secret",
    severity: "critical",
    name: "AWS access key ID",
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    impact: "AWS access key ID exposed. If paired with secret access key, full AWS account compromise possible.",
    fix: "Rotate in IAM immediately. Audit CloudTrail for any use. Move to server-only env or instance roles."
  },
  {
    id: "aws-secret-access-key-assignment",
    category: "secret",
    severity: "critical",
    name: "AWS secret access key assignment",
    // Matches `aws_secret_access_key = "40-char-base64"` style assignments
    regex: /aws[_-]?secret[_-]?access[_-]?key["'\s:=]{1,6}["']?([A-Za-z0-9/+=]{40})\b/gi,
    impact: "AWS secret access key embedded in source. Full AWS compromise risk.",
    fix: "Rotate in IAM immediately. Move to instance roles or secrets manager."
  },
  {
    id: "gcp-service-account-json",
    category: "secret",
    severity: "critical",
    name: "Google Cloud service account JSON",
    regex: /"type":\s*"service_account"[\s\S]{0,80}"private_key_id"/g,
    impact: "Google Cloud service account credentials embedded. Full GCP project compromise possible.",
    fix: "Revoke and rotate the service account key in GCP IAM. Audit Cloud Audit Logs."
  },
  {
    id: "gcp-api-key",
    category: "secret",
    severity: "high",
    name: "Google Cloud API key",
    regex: /\bAIza[0-9A-Za-z_\-]{35}\b/g,
    impact: "Google Cloud API key exposed. Could enable Maps/Translate/etc. abuse and billing fraud.",
    fix: "Restrict the key by HTTP referrer/IP in GCP console, or rotate."
  },
  {
    id: "anthropic-api-key",
    category: "secret",
    severity: "critical",
    name: "Anthropic API key",
    regex: /\bsk-ant-(api03|sid01|admin01)-[A-Za-z0-9\-_]{93,}\b/g,
    impact: "Anthropic API key exposed. Attacker can run arbitrary Claude calls on the victim's account.",
    fix: "Rotate at console.anthropic.com. Move to server-only env."
  },
  {
    id: "openai-api-key",
    category: "secret",
    severity: "critical",
    name: "OpenAI API key",
    regex: /\bsk-(proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b/g,
    impact: "OpenAI API key exposed. Attacker can run arbitrary model calls on the victim's account.",
    fix: "Rotate at platform.openai.com. Move to server-only env."
  },
  {
    id: "openai-api-key-legacy",
    category: "secret",
    severity: "critical",
    name: "OpenAI API key (legacy sk- format)",
    // Legacy 48+ char sk- tokens. Stricter than bare sk- prefix to reduce FPs.
    regex: /\bsk-[A-Za-z0-9]{48}\b/g,
    impact: "Legacy-format OpenAI API key exposed.",
    fix: "Rotate at platform.openai.com."
  },
  {
    id: "github-token",
    category: "secret",
    severity: "critical",
    name: "GitHub personal access / app token",
    regex: /\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,}\b/g,
    impact: "GitHub token exposed. Repo read/write, workflow abuse, and supply-chain pivots possible.",
    fix: "Revoke at github.com/settings/tokens. Audit recent repo activity."
  },
  {
    id: "gitlab-token",
    category: "secret",
    severity: "critical",
    name: "GitLab personal access token",
    regex: /\bglpat-[A-Za-z0-9_\-]{20,}\b/g,
    impact: "GitLab personal access token exposed.",
    fix: "Revoke the token in GitLab user settings."
  },
  {
    id: "slack-token",
    category: "secret",
    severity: "high",
    name: "Slack token",
    regex: /\bxox[abpsr]-[A-Za-z0-9-]{10,}\b/g,
    impact: "Slack token exposed. Workspace message read / post depending on scope.",
    fix: "Revoke at api.slack.com/apps."
  },
  {
    id: "slack-webhook",
    category: "secret",
    severity: "medium",
    name: "Slack incoming webhook",
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g,
    impact: "Slack incoming webhook URL. Attacker can spam/phish the workspace channel.",
    fix: "Revoke the webhook in the Slack app settings."
  },
  {
    id: "supabase-service-role",
    category: "secret",
    severity: "critical",
    name: "Supabase service_role JWT",
    regex: /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g,
    // validated in scan.js — we decode the payload and check for role:service_role
    meta: { jwt: true, requireClaim: { role: "service_role" } },
    impact: "Supabase service_role JWT bypasses row-level security. Full database read/write.",
    fix: "Rotate the service_role key in Supabase dashboard. Never ship to client."
  },
  {
    id: "clerk-secret-key",
    category: "secret",
    severity: "critical",
    name: "Clerk secret key",
    regex: /\bsk_(live|test)_[A-Za-z0-9]{32,}\b/g,
    impact: "Clerk secret key exposed. Full auth-provider API access — create/impersonate users.",
    fix: "Rotate in Clerk dashboard. Move to server-only env."
  },
  {
    id: "sendgrid-key",
    category: "secret",
    severity: "high",
    name: "SendGrid API key",
    regex: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g,
    impact: "SendGrid API key exposed. Attacker can send email from the org's domains.",
    fix: "Revoke in SendGrid, rotate, audit mail logs."
  },
  {
    id: "twilio-key",
    category: "secret",
    severity: "high",
    name: "Twilio account SID",
    regex: /\bAC[a-f0-9]{32}\b/g,
    impact: "Twilio account SID exposed. With auth token, full telephony abuse possible.",
    fix: "Confirm whether auth token is also exposed; rotate if so."
  },
  {
    id: "mailgun-key",
    category: "secret",
    severity: "high",
    name: "Mailgun API key",
    regex: /\bkey-[a-f0-9]{32}\b/g,
    impact: "Mailgun API key exposed.",
    fix: "Rotate in Mailgun dashboard."
  },
  {
    id: "private-key-pem",
    category: "secret",
    severity: "critical",
    name: "PEM-encoded private key",
    regex: /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    impact: "Private key material embedded. Depending on key, full identity/session compromise.",
    fix: "Rotate the key and any certificates derived from it. Investigate what it signs."
  },
  {
    id: "database-url",
    category: "secret",
    severity: "high",
    name: "Database connection string with credentials",
    regex: /\b(postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^\s"'<>]*:[^\s"'<>]+@[^\s"'<>]+/g,
    impact: "Database connection string with embedded credentials. Direct DB access if reachable from attacker network.",
    fix: "Rotate DB password, move to server-only env, review network ACLs."
  },
  {
    id: "jwt-generic",
    category: "secret",
    severity: "low",
    name: "JWT-like string (generic)",
    regex: /\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g,
    // Low severity by default — JWT hunting is noisy. Supabase service_role catches the dangerous case above.
    meta: { jwt: true, skipIfMatched: ["supabase-service-role"] },
    impact: "A JWT-formatted string is embedded in reconstructed source. Review payload for sensitive claims (role, sub, exp).",
    fix: "If it's a static service token, rotate and move server-side. If an anon/public token, confirm scope is truly public."
  },
  {
    id: "generic-bearer",
    category: "secret",
    severity: "low",
    name: "Hardcoded Bearer token assignment",
    regex: /["']?(Authorization|authorization)["']?\s*[:=]\s*["']Bearer\s+[A-Za-z0-9._\-]{16,}["']/g,
    impact: "A hardcoded Bearer token assignment was found. Might be a placeholder — review context.",
    fix: "If real, rotate. Replace with runtime-fetched credential."
  }
];

// --- Internal API routes -------------------------------------------------
// Patterns that strongly suggest privileged / internal surface.

export const ROUTE_PATTERNS = [
  {
    id: "internal-api-route",
    category: "route",
    severity: "high",
    name: "Internal API route",
    regex: /["'`](\/api\/internal\/[A-Za-z0-9\-_\/]+)[?"'`]/g,
    impact: "Exposes existence and path of an internal API. Attackers use this to enumerate privileged endpoints.",
    fix: "Move privileged routes off the public hostname or rename without the 'internal' hint. Enforce strong authz."
  },
  {
    id: "admin-route",
    category: "route",
    severity: "medium",
    name: "Admin route reference",
    regex: /["'`](\/admin(?:\/[A-Za-z0-9\-_]+)*)["'`]/g,
    impact: "Admin panel path hardcoded in client bundle. Helps attackers find the admin surface.",
    fix: "Ensure admin routes are gated by authn+authz+allowlisted IPs, not just obscurity."
  },
  {
    id: "underscore-internal-route",
    category: "route",
    severity: "high",
    name: "Underscore-prefixed internal route",
    regex: /["'`](\/_internal\/[A-Za-z0-9\-_\/]+)[?"'`]/g,
    impact: "Exposes internal-prefixed route in client code.",
    fix: "Review authz on this endpoint; consider moving off the public host."
  },
  {
    id: "debug-route",
    category: "route",
    severity: "medium",
    name: "Debug route reference",
    regex: /["'`](\/(debug|__debug__|_debug)\/[A-Za-z0-9\-_\/]+)[?"'`]/g,
    impact: "Debug route hardcoded. Often gated only in development.",
    fix: "Strip debug routes from production builds."
  },
  {
    id: "graphql-introspection-hint",
    category: "route",
    severity: "low",
    name: "GraphQL introspection endpoint referenced",
    regex: /["'`](\/graphql(?:\/internal)?)["'`]/g,
    impact: "GraphQL endpoint referenced. Confirm introspection is disabled in production.",
    fix: "Disable introspection in prod; enforce query allowlist if possible."
  }
];

// --- Feature flags -------------------------------------------------------

export const FLAG_PATTERNS = [
  {
    id: "feature-flag",
    category: "flag",
    severity: "medium",
    name: "Feature flag constant",
    // Capture FEATURE_FOO / ENABLE_FOO / BETA_FOO when used as an identifier
    regex: /\b(FEATURE_[A-Z0-9_]{3,}|ENABLE_[A-Z0-9_]{3,}|BETA_[A-Z0-9_]{3,}|EXPERIMENTAL_[A-Z0-9_]{3,})\b/g,
    impact: "Unreleased or experimental feature flag name leaked. Useful for competitor intel and attack-surface prediction.",
    fix: "Strip feature flag identifiers from client-shipped code. Evaluate flags server-side where possible."
  },
  {
    id: "launchdarkly-flag",
    category: "flag",
    severity: "medium",
    name: "LaunchDarkly-style flag variation call",
    regex: /\.variation\(\s*["'`][A-Za-z0-9\-_]+["'`]/g,
    impact: "LaunchDarkly flag key referenced directly in client source.",
    fix: "Consider bootstrapping flag values server-side so flag keys don't ship to the client."
  }
];

// --- Design intent comments ---------------------------------------------

export const COMMENT_PATTERNS = [
  {
    id: "todo-comment",
    category: "comment",
    severity: "info",
    name: "TODO / FIXME / HACK / XXX comment",
    // We match the whole line so evidence shows the full author note
    regex: /(^|[\s;>])\/\/[^\n]*\b(TODO|FIXME|FIX ME|HACK|XXX|BUG|WTF|KLUDGE)\b[^\n]*/g,
    impact: "Author notes reveal design weaknesses, known bugs, or planned changes. Attackers use these to find soft spots.",
    fix: "Strip source-code comments from shipped bundles, or don't ship source maps to production."
  },
  {
    id: "todo-block-comment",
    category: "comment",
    severity: "info",
    name: "TODO / FIXME inside block comment",
    regex: /\/\*[\s\S]{0,200}?\b(TODO|FIXME|FIX ME|HACK|XXX|BUG|WTF|KLUDGE)\b[\s\S]{0,200}?\*\//g,
    impact: "Block comment with design-intent marker.",
    fix: "Strip comments or don't ship source maps."
  }
];

// --- process.env references ---------------------------------------------

export const ENV_PATTERNS = [
  {
    id: "process-env-ref",
    category: "env",
    severity: "info",
    name: "process.env.<VAR> reference",
    regex: /\bprocess\.env\.([A-Z][A-Z0-9_]{2,})\b/g,
    impact: "Reveals the expected shape of the env layout. Useful for attackers probing deployment platforms (Vercel, Netlify, etc.).",
    fix: "Review whether these env names leak infra intent. Consider injecting only what the client needs."
  },
  {
    id: "import-meta-env-ref",
    category: "env",
    severity: "info",
    name: "import.meta.env.<VAR> reference (Vite)",
    regex: /\bimport\.meta\.env\.([A-Z][A-Z0-9_]{2,})\b/g,
    impact: "Vite env identifier reference. Low signal on its own.",
    fix: "Only variables prefixed with VITE_ should be client-safe."
  }
];

// --- PII / internal email & hostname patterns ---------------------------

/**
 * Build a PII pattern set scoped to the target's domain.
 * Example: target = "app.example.com" -> match emails @example.com
 * and internal hostnames like *.internal.example.com.
 */
export function buildOrgPatterns(targetHost) {
  if (!targetHost) return [];
  const apex = apexDomain(targetHost);
  const escaped = apex.replace(/\./g, "\\.");
  return [
    {
      id: "org-email",
      category: "pii",
      severity: "medium",
      name: `Internal email address (${apex})`,
      regex: new RegExp(`[A-Za-z0-9._%+\\-]+@${escaped}`, "g"),
      impact: "Employee email address leaked in client bundle. Useful for targeted phishing.",
      fix: "Remove the ownership comment or scrub during build."
    },
    {
      id: "internal-hostname",
      category: "pii",
      severity: "medium",
      name: `Internal hostname under ${apex}`,
      regex: new RegExp(`\\b(?:[a-z0-9][a-z0-9\\-]*\\.)*(?:internal|staging|stg|qa|dev|admin|corp|vpn)\\.${escaped}\\b`, "gi"),
      impact: "Non-public hostname leaked. Feeds directly into infra recon.",
      fix: "Don't reference internal hosts from the production client bundle."
    }
  ];
}

function apexDomain(host) {
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  // Handle simple .co.uk-style suffix for the common cases
  const twoLevel = parts.slice(-2).join(".");
  const threeLevel = parts.slice(-3).join(".");
  if (/\.(co|ac|gov|org|com)\.[a-z]{2}$/.test(threeLevel)) return threeLevel;
  return twoLevel;
}

// --- Codenames (user-supplied) ------------------------------------------

export function buildCodenamePatterns(list) {
  if (!list || !list.length) return [];
  return list.map((name) => ({
    id: `codename-${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
    category: "codename",
    severity: "high",
    name: `Internal codename: ${name}`,
    regex: new RegExp(`\\b${escapeRegex(name)}\\b`, "gi"),
    impact: `Internal codename "${name}" appears in reconstructed source. Leaks project/product intent.`,
    fix: "Scrub the codename from client-shipped code or don't ship source maps."
  }));
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// --- Entry point: build complete registry -------------------------------

export function buildRegistry({ targetHost, codenames = [] } = {}) {
  return [
    ...SECRET_PATTERNS,
    ...ROUTE_PATTERNS,
    ...FLAG_PATTERNS,
    ...COMMENT_PATTERNS,
    ...ENV_PATTERNS,
    ...buildOrgPatterns(targetHost),
    ...buildCodenamePatterns(codenames)
  ];
}

// --- JWT validation helper ----------------------------------------------

/**
 * Decode a JWT payload without verifying signature.
 * Used by scan.js to check Supabase-style role claims.
 */
export function decodeJwtPayload(token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const json = Buffer.from(padded, "base64").toString("utf8");
    return JSON.parse(json);
  } catch {
    return null;
  }
}
