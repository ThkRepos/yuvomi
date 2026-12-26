/** Run with `node --test deploy/gtb-login/` after `npm ci`. GTB is simulated, the client library is the one Yuvomi uses. */
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { after, before, beforeEach, test } from 'node:test';
import * as oidc from 'openid-client';
import { Gtb, proveKey } from './gtb.mjs';
import { parsePersons } from './persons.mjs';
import { createProvider } from './provider.mjs';

const SEAL = 'GS-00000-00000-00000-00001';
const ANNA = '11111111-1111-4111-8111-111111111111';
const STRANGER = '22222222-2222-4222-8222-222222222222';
const REDIRECT = 'https://plan.example.test/api/v1/auth/oidc/callback';
const SECRET = 's+/'.repeat(12);
const sealKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const quiet = { info() {}, warn() {}, error() {} };

let server;
let origin;
let listed;
let requests;
let answer;

/** Checks the signature like GTB does and answers from `requests`. */
async function fakeGtb(url, { body }) {
  const [header, claims, signature] = body.split('.');
  const read = (part) => JSON.parse(Buffer.from(part, 'base64url'));
  const { op, request, aud, iss, person, purpose } = read(claims);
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
    requests.set(id, { state: 'OPEN' });
    return Response.json({ request: id, qrPng: 'iVBORw0KGgo=' });
  }
  const entry = requests.get(request);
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
  origin = `http://127.0.0.1:${port}`;
  server = createProvider({
    issuer: `${origin}/gtb-login`, clientId: 'yuvomi', clientSecret: SECRET, redirectUri: REDIRECT, gtb,
    person: async (uuid) => listed.get(uuid) ?? null, log: quiet,
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
});
after(() => { server.close(); server.closeAllConnections(); });
beforeEach(() => { listed = new Map([[ANNA, 'Anna']]); requests = new Map(); answer = null; });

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
  return { response, checks, post };
}

const approve = (person) => { for (const entry of requests.values()) Object.assign(entry, { state: 'APPROVED', result: { person } }); };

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

test('an unlisted person gets the own UUID and no code', async () => {
  const login = await begin(await discover());
  await login.post('qr');
  approve(STRANGER);
  assert.deepEqual(await (await login.post('state')).json(), { state: 'UNKNOWN', person: STRANGER });
  assert.equal((await login.post('state')).status, 410);
});

test('a person removed before the code is used stays outside', async () => {
  const config = await discover();
  const login = await begin(config);
  const location = await approvedLocation(login);
  listed.clear();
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
