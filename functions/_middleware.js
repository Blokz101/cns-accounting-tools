/**
 * Cloudflare Pages edge middleware — runs before any file is served.
 *
 * Required environment variables (set as Secrets in Cloudflare dashboard):
 *   LOGIN_PASSWORD   — the shared password for the site
 *   SESSION_SECRET   — a long random string used to sign session tokens
 *                      generate one with: openssl rand -hex 32
 */

const SESSION_COOKIE = 'cns_auth';
const SESSION_HOURS  = 8;

export async function onRequest(context) {
  const { request, next, env } = context;
  const url = new URL(request.url);

  if (url.pathname === '/login') {
    return request.method === 'POST' ? handleLogin(request, env) : next();
  }

  if (url.pathname === '/logout') {
    return handleLogout(request);
  }

  const token = getCookie(request, SESSION_COOKIE);
  if (token && await verifyToken(token, env.SESSION_SECRET)) {
    return next();
  }

  return Response.redirect(new URL('/login', request.url).toString(), 302);
}

// ── Login ──────────────────────────────────────────────────────────────────

async function handleLogin(request, env) {
  if (!env.LOGIN_PASSWORD || !env.SESSION_SECRET) {
    return new Response(
      'Server misconfigured: set LOGIN_PASSWORD and SESSION_SECRET as Cloudflare secrets.',
      { status: 500 }
    );
  }

  const form = await request.formData();
  const submitted = form.get('password') ?? '';

  // Compare via SHA-256 digests so the byte-by-byte loop runs in constant time
  const [h1, h2] = await Promise.all([sha256(submitted), sha256(env.LOGIN_PASSWORD)]);
  if (!hexEqual(h1, h2)) {
    return Response.redirect(new URL('/login?error=1', request.url).toString(), 302);
  }

  const token = await generateToken(env.SESSION_SECRET);
  return new Response(null, {
    status: 302,
    headers: {
      Location: '/',
      'Set-Cookie': [
        `${SESSION_COOKIE}=${token}`,
        'Path=/',
        'HttpOnly',          // not accessible to JS — blocks XSS cookie theft
        'Secure',            // HTTPS only
        'SameSite=Strict',   // blocks CSRF
        `Max-Age=${SESSION_HOURS * 3600}`,
      ].join('; '),
    },
  });
}

// ── Logout ─────────────────────────────────────────────────────────────────

function handleLogout(request) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: '/login',
      'Set-Cookie': `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`,
    },
  });
}

// ── Session tokens ─────────────────────────────────────────────────────────
// Format: "<unix_expiry>.<hmac_hex>"
// Signed with HMAC-SHA256 using SESSION_SECRET — cannot be forged without the secret.

async function generateToken(secret) {
  const expiry = Math.floor(Date.now() / 1000) + SESSION_HOURS * 3600;
  const sig = await hmacHex(secret, String(expiry));
  return `${expiry}.${sig}`;
}

async function verifyToken(token, secret) {
  if (!secret) return false;
  const dot = token.indexOf('.');
  if (dot < 0) return false;
  const expiry = token.slice(0, dot);
  const sig    = token.slice(dot + 1);
  if (parseInt(expiry) < Math.floor(Date.now() / 1000)) return false;
  const expected = await hmacHex(secret, expiry);
  return hexEqual(sig, expected);
}

// ── Crypto helpers ─────────────────────────────────────────────────────────

async function hmacHex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false, ['sign']
  );
  const buf = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return bufToHex(buf);
}

async function sha256(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return bufToHex(buf);
}

function bufToHex(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Constant-time comparison of two equal-length hex strings.
// SHA-256 always produces 64 hex chars so this is always constant-time.
function hexEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ── Cookie parser ──────────────────────────────────────────────────────────

function getCookie(request, name) {
  const header = request.headers.get('Cookie') ?? '';
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}
