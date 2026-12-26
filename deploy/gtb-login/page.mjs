/** The sign-in page. Everything is inline and covered by a nonce, so the page loads nothing from elsewhere. */

const STYLE = `
:root { color-scheme: light dark; --bg: #f5f4f8; --card: #fff; --text: #1d1a26; --muted: #5d576b; --accent: #5b2bd6; --on: #fff; --line: #dcd8e6 }
@media (prefers-color-scheme: dark) { :root { --bg: #14121a; --card: #1f1c28; --text: #f1eff6; --muted: #b3adc2; --accent: #a98bff; --on: #14121a; --line: #3a3547 } }
* { box-sizing: border-box }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, sans-serif }
main { width: 100%; max-width: 400px; padding: 28px 24px; background: var(--card); border: 1px solid var(--line); border-radius: 16px; text-align: center }
h1 { margin: 0 0 8px; font-size: 1.4rem }
p { margin: 0 0 16px; color: var(--muted); overflow-wrap: anywhere }
#qr { display: block; width: 256px; max-width: 100%; aspect-ratio: 1; margin: 0 auto 16px; background: #fff; border-radius: 12px; image-rendering: pixelated }
#uuid { display: block; margin: 0 0 16px; padding: 12px; border: 1px solid var(--line); border-radius: 8px; font: 0.95rem/1.4 ui-monospace, monospace; overflow-wrap: anywhere; user-select: all; color: var(--text) }
button { min-height: 44px; padding: 0 20px; border: 0; border-radius: 10px; background: var(--accent); color: var(--on); font: inherit; font-weight: 600; cursor: pointer }
button:focus-visible, a:focus-visible { outline: 3px solid var(--accent); outline-offset: 3px }
a { display: inline-block; margin-top: 16px; padding: 10px; color: var(--accent) }
[hidden] { display: none !important }
`;

const SCRIPT = `
const $ = (id) => document.getElementById(id);
const texts = {
  OPEN: 'Öffne die GTB-App, wähle „Web-Anmeldung“ und scanne den Code.',
  SCANNED: 'Bestätige die Anmeldung jetzt auf dem Handy. Prüfe vorher, ob dort ' + location.hostname + ' steht.',
  APPROVED: 'Bestätigt. Du wirst angemeldet.',
  DECLINED: 'Die Anmeldung wurde auf dem Handy abgelehnt.',
  EXPIRED: 'Der Code ist abgelaufen.',
  CANCELLED: 'Die Anmeldung wurde abgebrochen.',
  BUSY: 'Gerade laufen zu viele Anmeldungen. Bitte versuche es in einer Minute erneut.',
  FAILED: 'GTB ist gerade nicht erreichbar. Bitte versuche es erneut.',
  GONE: 'Diese Anmeldung ist nicht mehr gültig. Bitte beginne von vorn.',
  UNKNOWN: 'Du bist hier noch nicht freigeschaltet. Gib diese Kennung an den Betreiber weiter:',
};
const post = async (step) => {
  const answer = await fetch(location.pathname.replace(/\\/authorize$/, '/' + step), { method: 'POST', signal: AbortSignal.timeout(20000) });
  if (answer.status === 429) return { state: 'BUSY' };
  if (answer.status === 410) return { state: 'GONE' };
  if (!answer.ok) throw new Error();
  return answer.json();
};
let failures = 0;
function show({ state, qrPng, person }) {
  $('text').textContent = texts[state];
  if (qrPng) $('qr').src = 'data:image/png;base64,' + qrPng;
  $('qr').hidden = state !== 'OPEN';
  $('uuid').textContent = person ?? '';
  $('uuid').hidden = !person;
  $('again').hidden = ['OPEN', 'SCANNED', 'APPROVED', 'GONE'].includes(state);
}
async function start() {
  failures = 0;
  $('again').hidden = true;
  try { show(await post('qr')); } catch { return show({ state: 'FAILED' }); }
  if (!$('qr').hidden) setTimeout(poll, 1500);
}
async function poll() {
  let answer;
  try { answer = await post('state'); failures = 0; } catch {
    if (++failures > 5) return show({ state: 'FAILED' });
    return setTimeout(poll, 2000);
  }
  show(answer);
  if (answer.location) return location.replace(answer.location);
  if (answer.state === 'OPEN' || answer.state === 'SCANNED') setTimeout(poll, 1500);
}
$('again').addEventListener('click', start);
start();
`;

export const page = (nonce) => `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mit GTB anmelden</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
<main>
<h1>Mit GTB anmelden</h1>
<p id="text" role="status">Code wird geladen.</p>
<img id="qr" alt="QR-Code für die GTB-App" hidden>
<code id="uuid" hidden></code>
<button id="again" type="button" hidden>Neuen Code anzeigen</button>
<div><a href="/login">Zurück</a></div>
<noscript><p>Für die Anmeldung muss JavaScript eingeschaltet sein.</p></noscript>
</main>
<script nonce="${nonce}">${SCRIPT}</script>
</body>
</html>
`;
