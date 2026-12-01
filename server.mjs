import {createServer} from 'node:http';
import {createHmac, randomBytes, timingSafeEqual} from 'node:crypto';
import {Pool} from 'pg';
import worker from './dist/server/index.mjs';

const {DATABASE_URL, SESSION_SECRET, STUDYSPACE_ACCOUNTS, RENDER_EXTERNAL_URL} = process.env;
if (!DATABASE_URL || !SESSION_SECRET || SESSION_SECRET.length < 32 || !STUDYSPACE_ACCOUNTS) {
  throw Error('Set DATABASE_URL, SESSION_SECRET (at least 32 characters), and STUDYSPACE_ACCOUNTS.');
}
const port = Number(process.env.PORT || 10000);
const origin = new URL(RENDER_EXTERNAL_URL || `http://localhost:${port}`).origin;
const cookieName = origin.startsWith('https:') ? '__Host-studyspace' : 'studyspace';
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const sign = (purpose, value) => createHmac('sha256', SESSION_SECRET).update(purpose + '\0' + value).digest('base64url');
function equal(left, right) {
  const a = Buffer.from(left), b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

let entries;
try {
  entries = Object.entries(JSON.parse(STUDYSPACE_ACCOUNTS));
  if (!entries.length || entries.some(([email, password]) =>
    !emailPattern.test(email) || email !== email.toLowerCase() ||
    typeof password !== 'string' || password.length < 12 || password.length > 200)) throw Error();
} catch {
  throw Error('STUDYSPACE_ACCOUNTS must map lowercase email addresses to passwords of 12 to 200 characters.');
}
const accounts = new Map(entries.map(([email, password]) => [email, sign('password', password)]));
const unknownPassword = sign('password', randomBytes(32).toString('hex'));
const pool = new Pool({connectionString:DATABASE_URL, connectionTimeoutMillis:5000});
pool.on('error', () => console.error('Database connection interrupted.'));
const DB = {
  prepare(sql) {
    let index = 0;
    const query = sql.replace(/\?/g, () => '$' + ++index);
    return {
      first: async () => (await pool.query(query)).rows[0],
      bind: (...params) => ({
        run: async () => ({meta:{changes:(await pool.query(query, params)).rowCount}}),
      }),
    };
  },
};

const cookieAge = 60 * 60 * 12;
function cookie(value, age) {
  return `${cookieName}=${value}; Max-Age=${age}; Path=/; HttpOnly; SameSite=Lax${origin.startsWith('https:') ? '; Secure' : ''}`;
}
function session(email) {
  const value = Buffer.from(JSON.stringify([email, Date.now() + cookieAge * 1000])).toString('base64url');
  return value + '.' + sign('session', value + '.' + accounts.get(email));
}
function signedIn(request) {
  const entry = (request.headers.cookie || '').split(';').map(part => part.trim())
    .find(part => part.startsWith(cookieName + '='));
  if (!entry) return null;
  try {
    const [value, signature, extra] = entry.slice(cookieName.length + 1).split('.');
    if (!value || !signature || extra) return null;
    const [email, expiry] = JSON.parse(Buffer.from(value, 'base64url').toString());
    const password = accounts.get(email);
    if (password && expiry > Date.now() && equal(signature, sign('session', value + '.' + password))) return email;
  } catch {}
  return null;
}

const attempts = new Map();
const cleanup = setInterval(() => {
  for (const [ip, entry] of attempts) if (entry.until <= Date.now()) attempts.delete(ip);
}, 60_000);
cleanup.unref();
function allowAttempt(request) {
  const ip = (request.headers['x-forwarded-for'] || '').split(',').at(-1).trim() ||
    request.socket.remoteAddress;
  let entry = attempts.get(ip);
  if (!entry || entry.until <= Date.now()) {
    if (!entry && attempts.size >= 10_000) return false;
    entry = {until:Date.now() + 15 * 60_000, count:0};
    attempts.set(ip, entry);
  }
  return ++entry.count <= 20;
}

const noStore = {'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'};
function signIn(message = '', status = 200) {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · StudySpace Library</title><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f6fb;color:#172554;font:1rem system-ui,sans-serif}
main{width:min(23rem,calc(100% - 5rem));padding:2rem;background:white;border:1px solid #dbe4f0;border-radius:16px}
h1{margin:0 0 .5rem;font-size:1.5rem}label{display:block;margin-top:1rem}
input,button{box-sizing:border-box;width:100%;margin-top:.35rem;padding:.7rem;font:inherit;border-radius:8px}
input{border:1px solid #94a3b8}button{margin-top:1rem;border:0;background:#1d4ed8;color:white;font-weight:600}
[role=alert]{color:#b91c1c}</style></head><body><main>
<h1>StudySpace Library</h1><p>Sign in to access the shared library.</p>
${message ? '<p role="alert">' + message + '</p>' : ''}
<form method="post" action="/login"><label>Email
<input type="email" name="email" autocomplete="username" maxlength="254" required></label>
<label>Password<input type="password" name="password" autocomplete="current-password" maxlength="200" required></label>
<button type="submit">Sign in</button></form></main></body></html>`, {
    status, headers:{...noStore,'Content-Type':'text/html; charset=utf-8',
      'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"},
  });
}
const redirect = (value, age) => new Response(null, {status:303,headers:{
  ...noStore, Location:'/', 'Set-Cookie':cookie(value, age),
}});
async function readBody(request, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({destroyOnReturn:false})) {
    size += chunk.length;
    if (size > limit) {
      request.resume();
      return null;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function handle(request) {
  const url = new URL(request.url, origin);
  if (url.origin !== origin) return new Response(null, {status:400});
  if (request.method === 'GET' && url.pathname === '/health') {
    await pool.query('SELECT 1');
    return new Response('OK');
  }
  const email = signedIn(request);
  if (request.method === 'GET' && url.pathname === '/' && !email) return signIn();
  if (request.method === 'POST' && ['/login','/logout'].includes(url.pathname)) {
    if (request.headers.origin !== origin) return new Response('Invalid request origin', {status:403});
    if (url.pathname === '/logout') return redirect('',0);
    if (!allowAttempt(request)) return signIn('Too many attempts. Try again later.',429);
    if (request.headers['content-type']?.split(';')[0].trim() !== 'application/x-www-form-urlencoded') return signIn('Invalid request.',415);
    const body = await readBody(request,4096);
    if (!body) return signIn('Request too large.',413);
    const fields = new URLSearchParams(body.toString());
    const address = (fields.get('email') || '').trim().toLowerCase();
    const password = accounts.get(address);
    const matches = equal(sign('password', fields.get('password') || ''), password || unknownPassword);
    if (!matches || !password) return signIn('Email or password is incorrect.',401);
    return redirect(session(address),cookieAge);
  }

  const headers = new Headers();
  if (email) headers.set('oai-authenticated-user-id',email);
  for (const name of ['origin','content-type']) {
    if (request.headers[name]) headers.set(name,request.headers[name]);
  }
  let body;
  if (request.method === 'PUT' && email) {
    body = await readBody(request,1_500_000);
    if (!body) return new Response('Request too large', {status:413});
  }
  const response = await worker.fetch(new Request(url,{method:request.method,headers,body}),{DB});
  response.headers.set('Content-Security-Policy',response.headers.get('Content-Security-Policy')
    ?.replace("form-action 'none'","form-action 'self'; frame-ancestors 'none'") ||
    "default-src 'none'; frame-ancestors 'none'");
  return response;
}
await pool.query(`CREATE TABLE IF NOT EXISTS library_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL,
  data TEXT NOT NULL
)`);
createServer(async (request, response) => {
  try {
    const result = await handle(request);
    response.writeHead(result.status,Object.fromEntries(result.headers));
    response.end(Buffer.from(await result.arrayBuffer()));
  } catch {
    response.writeHead(503,noStore);
    response.end('StudySpace is temporarily unavailable.');
  }
}).listen(port,'0.0.0.0');
