/**
 * GTB sign-in for Yuvomi. See README.md in this directory.
 *
 *   node server.mjs                  starts the service
 *   node server.mjs key <file>       creates the key of the seal and prints its public part
 *   node server.mjs prove <file> <check text>   prints the key proof for the seal register
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { Gtb, SEAL_ID, proveKey } from './gtb.mjs';
import { personsFile } from './persons.mjs';
import { createProvider } from './provider.mjs';

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

function httpsUrl(name) {
  const value = required(name);
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.search || url.hash || url.username) throw new Error(`${name} must be an https address`);
  return { value, url };
}

function serve() {
  const issuer = httpsUrl('OIDC_ISSUER');
  const redirect = httpsUrl('OIDC_REDIRECT_URI');
  const gtb = httpsUrl('GTB_ORIGIN');
  if (issuer.value.endsWith('/')) throw new Error('OIDC_ISSUER must not end with a slash');
  if (gtb.url.origin !== gtb.value) throw new Error('GTB_ORIGIN must be an origin without a path');
  const sealId = required('GTB_SEAL_ID');
  if (!SEAL_ID.test(sealId)) throw new Error('GTB_SEAL_ID is not a seal ID');
  const clientSecret = required('OIDC_CLIENT_SECRET');
  if (clientSecret.length < 32) throw new Error('OIDC_CLIENT_SECRET needs at least 32 characters');

  const server = createProvider({
    issuer: issuer.value, clientId: required('OIDC_CLIENT_ID'), clientSecret, redirectUri: redirect.value,
    gtb: new Gtb({ origin: gtb.value, sealId, privateKey: readFileSync(required('GTB_SEAL_KEY_FILE'), 'utf8') }),
    person: personsFile(required('GTB_PERSONS_FILE')),
  });
  const port = Number(process.env.PORT || 3001);
  server.listen(port, () => console.info(`GTB sign-in listens on port ${port}`));
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => { server.close(); server.closeAllConnections(); });
}

const [command, file, challenge] = process.argv.slice(2);
if (command === undefined) {
  serve();
} else if (command === 'key' && file) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  // Never replaces a key, because the seal would be lost with it.
  writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
  console.log(createPublicKey(createPrivateKey(readFileSync(file))).export({ type: 'spki', format: 'pem' }));
} else if (command === 'prove' && file && challenge) {
  console.log(proveKey(readFileSync(file, 'utf8'), challenge));
} else {
  console.error('Usage: node server.mjs [key <file> | prove <file> <check text>]');
  process.exitCode = 1;
}
