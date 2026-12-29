'use strict';
// Entschlüsselt die App im Browser. Das Passwort verlässt das Gerät nicht. Gespeichert wird nur der daraus
// berechnete Schlüssel, damit die Eingabe einmal pro Gerät reicht.
{
  const el = id => document.getElementById(id), MERKER = 'schluessel';
  const zuBytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const zuB64 = bytes => btoa(String.fromCharCode(...bytes));

  const schluesselAus = async (passwort, d) => {
    const roh = await crypto.subtle.importKey('raw', new TextEncoder().encode(passwort.normalize('NFC').trim()), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: zuBytes(d.salz), iterations: d.runden }, roh, 256));
  };
  // Liefert null, wenn der Schlüssel nicht passt: AES-GCM prüft das selbst.
  const entschluessle = async (bytes, d) => {
    try {
      const k = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['decrypt']);
      return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: zuBytes(d.iv) }, k, zuBytes(d.daten))));
    } catch { return null; }
  };
  const starte = app => {
    el('torstil').remove();
    const stil = document.createElement('style');
    stil.textContent = app.stil;
    document.head.append(stil);
    document.body.innerHTML = app.seite;
    for (const code of app.skripte) {
      const s = document.createElement('script');
      s.textContent = code;
      document.body.append(s);
    }
  };

  (async () => {
    let d;
    try { d = await (await fetch('inhalt.json')).json(); } catch {
      el('tor').hidden = false;
      el('meldung').textContent = 'Die App konnte nicht geladen werden. Bitte mit Internet neu öffnen.';
      return;
    }
    try {
      const gemerkt = localStorage.getItem(MERKER), app = gemerkt && await entschluessle(zuBytes(gemerkt), d);
      if (app) return starte(app);
      if (gemerkt) el('meldung').textContent = 'Das Passwort wurde geändert. Bitte neu eingeben.';
    } catch {}
    el('tor').hidden = false;
    el('zeigen').addEventListener('change', ev => { el('passwort').type = ev.target.checked ? 'text' : 'password'; });
    el('tor').addEventListener('submit', async ev => {
      ev.preventDefault();
      el('los').disabled = true;
      el('meldung').textContent = 'Wird geprüft …';
      const bytes = await schluesselAus(el('passwort').value, d), app = await entschluessle(bytes, d);
      if (app) {
        try { localStorage.setItem(MERKER, zuB64(bytes)); } catch {}
        el('passwort').blur();
        return starte(app);
      }
      el('los').disabled = false;
      el('meldung').textContent = 'Das Passwort stimmt nicht.';
      el('passwort').select();
    });
  })();
}
