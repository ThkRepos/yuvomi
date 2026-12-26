# Yuvomi mit GTB-Login

Nur Personen, die ein Hauptbenutzer freigegeben hat, kommen in Yuvomi. Ein Passwort gibt es nach der Einrichtung nicht mehr.

Yuvomi selbst bleibt unverändert und lässt sich weiter normal aktualisieren. Der Dienst `gtb-login` in diesem Verzeichnis ist für Yuvomi ein Anmeldedienst nach OpenID Connect. Er braucht nur Node, keine weiteren Pakete.

1. Yuvomi leitet zur Seite `/gtb-login/authorize` auf derselben Adresse weiter, dort steht ein QR-Code.
2. Die Person scannt ihn in der GTB-App unter **Web-Anmeldung** und bestätigt. Das Handy zeigt Betreiber und Adresse aus dem GTB-Siegel.
3. GTB nennt dem Dienst eine UUID. Sie ist für dieselbe Person immer gleich und gilt nur für diese Adresse. Name und andere Daten gibt GTB nicht weiter.
4. Ist die Person freigegeben, öffnet Yuvomi ihr Konto. Sonst kommt sie auf die Warteliste und sieht einen Code, die ersten acht Zeichen ihrer UUID. Sobald ein Hauptbenutzer sie freigibt, geht die Seite von selbst weiter.

## Voraussetzungen

- Ein Container oder eine VM mit Docker und Compose. Yuvomi braucht ab 256 MB Arbeitsspeicher. Wetter, Kalenderabgleich und Mails brauchen einen Weg ins Internet.
- GTB mit der Anmeldung für Personen (`person` in `demo-shop/SCHNITTSTELLE.md` im GTB-Repository). Ein älteres GTB nennt keine UUID, dann kommt niemand hinein.
- Ein GTB-Siegel für genau die Adresse von Yuvomi.

## Einrichten

Dieses Verzeichnis auf den Container kopieren, `env.example` als `.env` ablegen und ausfüllen.

**1. Schlüssel für das Siegel.** Der private Teil bleibt auf dem Container.

```bash
mkdir -p gtb people && sudo chown -R 1000:1000 gtb people && sudo chmod 700 gtb people
werkzeug() { sudo docker run --rm -u 1000:1000 -v "$PWD:/app:ro" -v "$PWD/gtb:/gtb" node:24-slim node /app/server.mjs "$@"; }
werkzeug key /gtb/seal-key.pem
```

**2. Siegel.** Den ausgegebenen öffentlichen Schlüssel für `seal-request` mit `domain` = `plan.kirschner.li` verwenden. Das Register nennt Siegel-ID, TXT-Eintrag und Prüftext. TXT-Eintrag im DNS anlegen und den Prüftext beantworten:

```bash
werkzeug prove /gtb/seal-key.pem '<Prüftext>'
```

Das Ergebnis ist `keyProof` für `seal-approve`. Danach die Siegel-ID als `GTB_SEAL_ID` eintragen.

**3. Reverse Proxy.** Zuerst mit `ss -ltn` prüfen, dass beide Ports auf dem Docker-Host frei sind. Sonst veröffentlicht der Proxy den Dienst, der dort schon läuft. Andere Ports stehen in `.env`. Ein Proxy-Host für `plan.kirschner.li` mit Zertifikat und **Force SSL**, Ziel `http`, `LISTEN_ADDRESS`, Port 3010. Websockets sind nicht nötig. Dazu unter **Custom Locations** der Pfad `/gtb-login/` mit Ziel `http`, `LISTEN_ADDRESS`, Port 3001. Der Pfad muss unverändert ankommen, also kein Schrägstrich oder Pfad hinter dem Port. Die Ports 3010 und 3001 darf nur der Proxy erreichen.

**4. Start und erstes Konto.** Sofort nach dem Start selbst einrichten, denn wer zuerst kommt, legt das Administratorkonto an.

```bash
sudo docker compose config --quiet && sudo docker compose up -d
```

1. `https://plan.kirschner.li` öffnen und das erste Konto mit einem Passwort anlegen.
2. Unter **Einstellungen**, **Konto** auf **SSO-Konto verknüpfen** gehen und den QR-Code scannen.
3. Die Seite zeigt einen Code. Damit auf dem Docker-Host den ersten Hauptbenutzer bestimmen, die Seite geht dann weiter:

```bash
sudo docker compose exec gtb-login node server.mjs admin '7745 E724' 'Anna Beispiel'
```

Ab jetzt nimmt Yuvomi keine Passwörter mehr an.

## Personen

Hauptbenutzer verwalten die Personen unter `https://plan.kirschner.li/gtb-login/admin`, auf der Anmeldeseite über **Personen verwalten**. Sie melden sich dort mit dem GTB-Handy an, nach 30 Minuten erneut.

- **Aufnehmen:** Die Person wählt auf der Anmeldeseite **Mit SSO anmelden**, scannt und nennt ihren Code. Der Hauptbenutzer vergleicht ihn, gibt einen Namen ein und wählt **Freigeben**. Yuvomi legt das Konto bei der ersten Anmeldung an.
- **Sperren:** Danach auch das Konto in Yuvomi deaktivieren, die Seite führt dorthin. Eine offene Sitzung läuft in Yuvomi sonst weiter, bis zu 90 Tage nach der letzten Benutzung.
- **Weitere Hauptbenutzer:** Mindestens zwei bestimmen, falls ein Handy ausfällt. Der letzte Hauptbenutzer lässt sich nicht entfernen. Hauptbenutzer sind keine Administratoren in Yuvomi, das ist dort eine eigene Einstellung.
- **Kein Hauptbenutzer erreichbar:** Den Befehl aus Schritt 4 auf dem Docker-Host mit dem Code einer anderen Person ausführen.

Alles steht in `people/people.json`, das gehört in die Sicherung. Die Warteliste hält 50 Personen, danach weicht die älteste. Freigaben und Sperren stehen mit UUID im Protokoll des Containers.

**Umstieg von `gtb/persons.txt`:** Die Einträge gelten weiter, bis `people.json` zum ersten Mal geschrieben wird, und werden dabei übernommen. Den Ordner `people` wie in Schritt 1 anlegen, den Dienst neu erstellen und den ersten Hauptbenutzer mit dem Befehl aus Schritt 4 bestimmen. Danach zählt `persons.txt` nicht mehr.

## Grenzen

- Auf dem Android-Handy mit der GTB-App erscheint statt des Scannens der Knopf **GTB-App auf diesem Handy öffnen**. Dafür müssen GTB und die App den Rückweg kennen (`back` in `demo-shop/SCHNITTSTELLE.md`), sonst fehlt der Knopf. Die App kehrt in den Standardbrowser zurück, die Anmeldung muss also dort begonnen haben.
- Ohne GTB kommt niemand neu hinein. Im Notfall in `compose.yaml` `AUTH_ALLOW_PASSWORD_LOGIN` auf `"true"` setzen und neu starten, dann gilt das Passwort aus Schritt 4 wieder.
- Ein QR-Code lässt sich weiterleiten. Vor dem Bestätigen die Adresse auf dem Handy prüfen.
- Je Minute gibt es höchstens 40 QR-Codes für alle zusammen. Wer die Seite dauernd aufruft, kann andere kurz aufhalten.
- Ein Neustart des Dienstes bricht nur gerade laufende Anmeldungen ab. Hauptbenutzer melden sich neu an.
- Die Seite für Hauptbenutzer liegt auf derselben Adresse wie Yuvomi. Schadcode in Yuvomi könnte sie in einem Browser mit offener Anmeldung bedienen, deshalb danach abmelden.
- Wird das Siegel durch ein neues mit anderer Siegel-ID ersetzt, ändern sich alle UUIDs. Eine Verlängerung ändert nichts.

## Prüfen

```bash
npm ci && node --test deploy/gtb-login/gtb-login.test.mjs   # im Repository
curl -s https://plan.kirschner.li/gtb-login/.well-known/openid-configuration
```
