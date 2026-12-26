/** Run with `node --test deploy/gtb-login/gtb-login.test.mjs` after `npm ci`. GTB is simulated, the client library is the one Yuvomi uses. */
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import * as oidc from 'openid-client';
import { Gtb, proveKey } from './gtb.mjs';
import { People, parsePersons } from './persons.mjs';
import { createProvider } from './provider.mjs';

const SEAL = 'GS-00000-00000-00000-00001';
const ANNA = '11111111-1111-4111-8111-111111111111';
const STRANGER = '22222222-2222-4222-8222-222222222222';
const REDIRECT = 'https://plan.example.test/api/v1/auth/oidc/callback';
const SECRET = 's+/'.repeat(12);
const sealKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const directory = mkdtempSync(join(tmpdir(), 'gtb-login-'));
const file = join(directory, 'people.json');
const quiet = { info() {}, warn() {}, error() {} };

let server;
let origin;
let people;
let requests;
let answer;
let appLink;
const CODE = 'c'.repeat(43);

/** Checks the signature like GTB does and answers from `requests`. */
async function fakeGtb(url, { body }) {
  const [header, claims, signature] = body.split('.');
  const read = (part) => JSON.parse(Buffer.from(part, 'base64url'));
  const { op, request, aud, iss, person, purpose, back, code } = read(claims);
  assert.equal(url, `https://gtb.example.test/shop/v1/${op}`);
  assert.deepEqual(read(header), { alg: 'ES256', typ: 'gtb-shop+jws', kid: SEAL });
  assert.equal(aud, 'https://gtb.example.test');
  assert.equal(iss, SEAL);
  assert.ok(verify('sha256', Buffer.from(`${header}.${claims}`),
    { key: sealKey.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
  if (answer) return answer;
  if (op === 'open') {
    assert.deepEqual({ person, purpose }, { person: true, purpose: 'OWNER' });
    const id = crypto.randomUUID();
    requests.set(id, { state: 'OPEN', back });
    return Response.json({ request: id, qrPng: 'iVBORw0KGgo=', appLink });
  }
  const entry = requests.get(request);
  if (op === 'return') {
    if (entry.state !== 'RETURN' || code !== CODE) return new Response('', { status: 409 });
    entry.state = 'APPROVED';
  }
  if (op === 'cancel') entry.state = 'CANCELLED';
  if (op === 'redeem') return entry.state === 'APPROVED' ? Response.json(entry.result) : new Response('', { status: 409 });
  return Response.json({ state: entry.state });
}

before(async () => {
  const gtb = new Gtb({
    origin: 'https://gtb.example.test', sealId: SEAL, fetch: fakeGtb,
    privateKey: sealKey.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  });
  const { createServer } = await import('node:net');
  const port = await new Promise((resolve) => {
    const probe = createServer().listen(0, '127.0.0.1', () => { const { port: free } = probe.address(); probe.close(() => resolve(free)); });
  });
  people = new People({ file, log: quiet });
  origin = `http://127.0.0.1:${port}`;
  server = createProvider({
    issuer: `${origin}/gtb-login`, clientId: 'yuvomi', clientSecret: SECRET, redirectUri: REDIRECT, gtb,
    people, log: quiet,
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
});
after(() => { server.close(); server.closeAllConnections(); rmSync(directory, { recursive: true }); });
beforeEach(() => { rmSync(file, { force: true }); people.appoint(ANNA, 'Anna'); requests = new Map(); answer = null; appLink = undefined; });

const discover = (secret = SECRET) => oidc.discovery(new URL(`${origin}/gtb-login`), 'yuvomi', secret,
  oidc.ClientSecretBasic(secret), { execute: [oidc.allowInsecureRequests, oidc.enableNonRepudiationChecks] });

async function begin(config, change = {}) {
  const verifier = oidc.randomPKCECodeVerifier();
  const checks = { pkceCodeVerifier: verifier, expectedState: oidc.randomState(), expectedNonce: oidc.randomNonce() };
  const url = oidc.buildAuthorizationUrl(config, {
    redirect_uri: REDIRECT, scope: 'openid email profile', state: checks.expectedState, nonce: checks.expectedNonce,
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256', ...change,
  });
  const response = await fetch(url);
  const cookie = response.headers.get('set-cookie')?.split(';')[0];
  const post = (step, headers = { cookie }) => fetch(`${origin}/gtb-login/${step}`, { method: 'POST', headers });
  return { response, checks, post, cookie };
}

const approve = (person) => { for (const entry of requests.values()) Object.assign(entry, { state: 'APPROVED', result: { person } }); };

const send = (step, cookie, value, headers) => fetch(`${origin}/gtb-login/${step}`, {
  method: 'POST', headers: Object.fromEntries(Object.entries({ cookie, origin, ...headers }).filter(([, v]) => v !== undefined)),
  ...(value && { body: JSON.stringify(value) }),
});

async function adminScan(person) {
  const cookie = (await send('admin/login')).headers.get('set-cookie').split(';')[0];
  await send('qr', cookie);
  approve(person);
  const response = await send('state', cookie);
  return { ...(await response.json()), cookie: response.headers.get('set-cookie') };
}

async function signInAsMain(person) {
  const { state, cookie } = await adminScan(person);
  assert.equal(state, 'ADMIN');
  assert.match(cookie, /HttpOnly; Secure; SameSite=Strict/);
  return (step, value, headers) => send(step, cookie.split(';')[0], value, headers);
}

async function approvedLocation(login, person = ANNA) {
  await login.post('qr');
  approve(person);
  return (await (await login.post('state')).json()).location;
}

test('a listed person signs in, and the code counts once', async () => {
  const config = await discover();
  const login = await begin(config);
  assert.match(login.response.headers.get('set-cookie'), /HttpOnly; Secure; SameSite=Strict/);
  assert.deepEqual(await (await login.post('qr')).json(), { state: 'OPEN', qrPng: 'iVBORw0KGgo=' });
  assert.deepEqual(await (await login.post('state')).json(), { state: 'OPEN' });
  approve(ANNA);
  const { state, location } = await (await login.post('state')).json();
  assert.equal(state, 'APPROVED');
  assert.ok(location.startsWith(`${REDIRECT}?code=`));
  const tokens = await oidc.authorizationCodeGrant(config, new URL(location), login.checks);
  assert.equal(tokens.claims().sub, ANNA);
  assert.deepEqual(await oidc.fetchUserInfo(config, tokens.access_token, ANNA), { sub: ANNA, name: 'Anna', preferred_username: 'Anna' });
  await assert.rejects(oidc.authorizationCodeGrant(config, new URL(location), login.checks), { error: 'invalid_grant' });
  assert.equal((await login.post('state')).status, 410);
});

test('a new person waits, and gets in without a second scan once a main user agrees', async () => {
  const config = await discover();
  const login = await begin(config);
  await login.post('qr');
  approve(STRANGER);
  const state = async () => (await login.post('state')).json();
  assert.deepEqual(await state(), { state: 'WAITING', person: STRANGER });
  assert.deepEqual(await state(), { state: 'WAITING', person: STRANGER });
  const main = await signInAsMain(ANNA);
  const { me, people: listed } = await (await main('admin/list')).json();
  assert.equal(me, ANNA);
  assert.deepEqual(listed.map(({ person, state: s, admin }) => [person, s, admin]), [[ANNA, 'ACTIVE', true], [STRANGER, 'WAITING', false]]);
  assert.deepEqual(await (await main('admin/change', { person: STRANGER, action: 'allow', name: ' ' })).json(), { error: 'NAME' });
  assert.equal((await main('admin/change', { person: STRANGER, action: 'allow', name: ' Bob\n Beispiel ' })).status, 200);
  const { location } = await state();
  const tokens = await oidc.authorizationCodeGrant(config, new URL(location), login.checks);
  assert.equal((await oidc.fetchUserInfo(config, tokens.access_token, STRANGER)).name, 'Bob Beispiel');
});

test('a blocked person stays outside and does not come back to the waiting list', async () => {
  people.meet(STRANGER);
  people.change(STRANGER, 'block');
  const login = await begin(await discover());
  await login.post('qr');
  approve(STRANGER);
  assert.deepEqual(await (await login.post('state')).json(), { state: 'BLOCKED', person: STRANGER });
  assert.equal(people.name(STRANGER), null);
});

test('only main users open the page, and only until they are blocked', async () => {
  people.meet(STRANGER);
  assert.equal((await adminScan(STRANGER)).state, 'NOADMIN');
  people.change(STRANGER, 'allow', 'Bob');
  assert.equal((await adminScan(STRANGER)).state, 'NOADMIN');
  people.change(STRANGER, 'admin');
  const bob = await signInAsMain(STRANGER);
  assert.equal((await bob('admin/list')).status, 200);
  people.change(STRANGER, 'block');
  assert.equal((await bob('admin/list')).status, 401);
  assert.equal((await bob('admin/change', { person: STRANGER, action: 'allow', name: 'Bob' })).status, 401);
  assert.equal(people.name(STRANGER), null);
});

test('the page takes no step without its cookie or from another address', async () => {
  const main = await signInAsMain(ANNA);
  people.meet(STRANGER);
  const wanted = { person: STRANGER, action: 'allow', name: 'Bob' };
  assert.equal((await main('admin/change', wanted, { origin: 'https://evil.example.test' })).status, 403);
  assert.equal((await main('admin/change', wanted, { origin: undefined })).status, 403);
  assert.equal((await main('admin/change', wanted, { cookie: undefined })).status, 401);
  assert.equal(people.name(STRANGER), null);
  await main('admin/logout');
  assert.equal((await main('admin/change', wanted)).status, 401);
  // The cookie of a usual sign-in, or a main user's usual sign-in, opens nothing.
  const login = await begin(await discover());
  await approvedLocation(login);
  assert.equal((await login.post('admin/list', { cookie: login.cookie, origin })).status, 401);
});

test('the last main user stays, and the waiting list has a limit', () => {
  for (const action of ['block', 'member']) assert.throws(() => people.change(ANNA, action), { message: 'LAST' });
  assert.ok(people.isAdmin(ANNA));
  const all = Array.from({ length: 60 }, () => crypto.randomUUID());
  all.forEach((uuid) => people.meet(uuid));
  assert.deepEqual(people.list().slice(1).map(({ person }) => person), all.slice(10));
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(people.appoint(`${all[59].slice(0, 4).toUpperCase()} ${all[59].slice(4, 8)}`, 'Bob'), 'Bob');
  assert.ok(people.isAdmin(all[59]));
  for (const wrong of ['', 'FFFF', '0000 0000', 'Bob']) assert.throws(() => people.appoint(wrong, 'x'));
  assert.throws(() => people.change('__proto__', 'allow', 'x'), { message: 'UNKNOWN' });
});

test('the old persons file counts until the first change, and a broken file admits nobody', () => {
  rmSync(file);
  const oldFile = join(directory, 'persons.txt');
  writeFileSync(oldFile, `${ANNA} Anna\n`);
  const moved = new People({ file, oldFile, log: quiet });
  assert.equal(moved.name(ANNA), 'Anna');
  assert.equal(moved.isAdmin(ANNA), false);
  assert.equal(moved.appoint(ANNA, ''), 'Anna');
  writeFileSync(oldFile, `${STRANGER} Bob\n`);
  assert.equal(moved.name(STRANGER), null);
  assert.ok(JSON.parse(readFileSync(file, 'utf8'))[ANNA].admin);
  writeFileSync(file, '{');
  assert.throws(() => moved.name(ANNA));
});

test('a person removed before the code is used stays outside', async () => {
  const config = await discover();
  const login = await begin(config);
  const location = await approvedLocation(login);
  people.appoint(STRANGER, 'Bob');
  people.change(ANNA, 'block');
  await assert.rejects(oidc.authorizationCodeGrant(config, new URL(location), login.checks), { error: 'invalid_grant' });
});

test('only the browser that started the sign-in gets the result', async () => {
  const login = await begin(await discover());
  await login.post('qr');
  approve(ANNA);
  assert.equal((await login.post('state', {})).status, 410);
  const other = await begin(await discover());
  assert.equal((await other.post('state')).status, 410);
});

test('on the phone with the app the result needs the code and the browser that started', async () => {
  appLink = 'gtb-lab://open?code=gtb-lab-owner%3Av1%3Ax';
  const config = await discover();
  const login = await begin(config);
  assert.equal((await (await login.post('qr')).json()).appLink, appLink);
  const [entry] = requests.values();
  assert.equal(entry.back, '/gtb-login/return');
  assert.equal((await fetch(`${origin}/gtb-login/return`)).headers.get('set-cookie'), null);
  Object.assign(entry, { state: 'RETURN', result: { person: ANNA } });
  assert.deepEqual(await (await login.post('state')).json(), { state: 'RETURN' });
  const other = await begin(config);
  await other.post('qr');
  assert.equal((await send('return', other.cookie, { code: CODE })).status, 410);
  assert.equal((await send('return', undefined, { code: CODE })).status, 410);
  assert.equal((await send('return', login.cookie, { code: 'x'.repeat(43) })).status, 410);
  assert.equal((await send('return', login.cookie, { code: 'short' })).status, 400);
  assert.equal(entry.state, 'RETURN');
  const answers = await Promise.all([send('return', login.cookie, { code: CODE }), login.post('state')]);
  const [{ state, location }, first] = await Promise.all(answers.map((response) => response.json()));
  assert.equal(state, 'APPROVED');
  // The first tab never gets it, whichever request is faster.
  assert.equal(first.location, undefined);
  assert.equal((await oidc.authorizationCodeGrant(config, new URL(location), login.checks)).claims().sub, ANNA);
  assert.equal((await send('return', login.cookie, { code: CODE })).status, 410);
  appLink = 'javascript:alert(1)';
  assert.equal((await (await other.post('qr')).json()).appLink, undefined);
});

test('a main user returns to the page for persons', async () => {
  const cookie = (await send('admin/login')).headers.get('set-cookie').split(';')[0];
  await send('qr', cookie);
  const [entry] = requests.values();
  assert.equal(entry.back, '/gtb-login/admin');
  Object.assign(entry, { state: 'RETURN', result: { person: ANNA } });
  const response = await send('return', cookie, { code: CODE });
  assert.equal((await response.json()).state, 'ADMIN');
  assert.match(response.headers.get('set-cookie'), /^__Secure-gtb-admin=/);
});

test('a second page query for the same approval gives no second code', async () => {
  const login = await begin(await discover());
  await login.post('qr');
  approve(ANNA);
  const answers = await Promise.all([login.post('state'), login.post('state')]);
  assert.deepEqual(answers.map(({ status }) => status).sort(), [200, 410]);
});

test('a wrong secret or PKCE verifier gives no token', async () => {
  const wrong = await discover('x'.repeat(40));
  const login = await begin(wrong);
  const location = new URL(await approvedLocation(login));
  await assert.rejects(oidc.authorizationCodeGrant(wrong, location, login.checks));
  const config = await discover();
  await assert.rejects(oidc.authorizationCodeGrant(config, location,
    { ...login.checks, pkceCodeVerifier: oidc.randomPKCECodeVerifier() }), { error: 'invalid_grant' });
});

test('foreign clients, addresses and flows are refused without a redirect', async () => {
  const config = await discover();
  for (const change of [{ client_id: 'other' }, { redirect_uri: 'https://evil.example.test/' }, { response_type: 'token' },
    { code_challenge_method: 'plain' }, { code_challenge: '' }, { scope: 'profile' }]) {
    const { response } = await begin(config, change);
    assert.equal(response.status, 400, JSON.stringify(change));
    assert.equal(response.headers.get('set-cookie'), null);
  }
  assert.equal((await fetch(`${origin}/gtb-login/userinfo`)).status, 401);
  assert.equal((await fetch(`${origin}/authorize`)).status, 404);
});

test('nobody gets in while GTB is down or does not name the person yet', async () => {
  const login = await begin(await discover());
  await login.post('qr');
  for (const entry of requests.values()) Object.assign(entry, { state: 'APPROVED', result: { owner: true } });
  assert.equal((await login.post('state')).status, 503);
  answer = new Response('', { status: 403 });
  assert.equal((await login.post('qr')).status, 503);
});

test('the persons file ignores broken lines and nothing else', () => {
  const { people, broken } = parsePersons(`\uFEFF# Familie\r\n${ANNA}  Anna Beispiel\r\n\nno-uuid Bob\n${STRANGER}\n${ANNA.toUpperCase()} Doppelt\n`);
  assert.deepEqual([...people], [[ANNA, 'Anna Beispiel']]);
  assert.deepEqual(broken, [4, 5, 6]);
});

test('the seal key signs only check texts of the seal register', () => {
  const pem = sealKey.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const text = `gtb-siegel-shop-key-v1:${SEAL}:abcdefghijklmnopqrstuvwx`;
  assert.ok(verify('sha256', Buffer.from(text), createPublicKey(sealKey.publicKey.export({ type: 'spki', format: 'pem' })), Buffer.from(proveKey(pem, text), 'base64')));
  assert.throws(() => proveKey(pem, 'something else'));
});
