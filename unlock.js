// Grobben Finance Mobile — snellere opstart met dezelfde encryptie-instellingen.
const $ = id => document.getElementById(id);
const magic = new TextEncoder().encode('GFENC001');

export async function decryptSnapshot(bytes, password) {
  if (bytes.length < 52 || !magic.every((v, i) => bytes[i] === v)) {
    throw Error('Onbekend bestandsformaat.');
  }
  const header = bytes.subarray(0, 36);
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: bytes.subarray(8, 24), iterations: 600000, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.subarray(24, 36), additionalData: header, tagLength: 128 },
    key,
    bytes.subarray(36)
  ));
}

async function getFile(name, type) {
  // Laat de bestaande no-store-policy intact: geen onversleutelde data opslaan.
  const response = await fetch('./' + name, { cache: 'no-store', credentials: 'same-origin' });
  if (!response.ok) throw Error('Bestand niet beschikbaar: ' + name);
  return type === 'json' ? response.json() : new Uint8Array(await response.arrayBuffer());
}

if (typeof document !== 'undefined') {
  const start = performance.now();
  const report = (stage, startTime = start) => {
    console.info(`[GF unlock] ${stage}: ${((performance.now() - startTime) / 1000).toFixed(3)} s`);
  };

  // Al tijdens het typen van het wachtwoord ophalen. Alleen VERSLEUTELDE data
  // en openbare app-code worden voorbereid; ontcijferen gebeurt pas na submit.
  let filesPromise;
  const prepareFiles = () => {
    if (!filesPromise) {
      const started = performance.now();
      filesPromise = Promise.all([
        getFile('finance.enc'),
        getFile('app.json', 'json')
      ]).then(result => {
        report('Versleutelde gegevens + app-code opgehaald', started);
        return result;
      }).catch(error => {
        // Bij een tijdelijke netwerkfout mag de gebruiker opnieuw proberen.
        filesPromise = undefined;
        throw error;
      });
      // Voorkomt unhandled rejection wanneer prefetch faalt vóór submit.
      filesPromise.catch(() => {});
    }
    return filesPromise;
  };

  // Voorbereiden nadat de pagina/interactie zichtbaar is; dit blokkeert de gate niet.
  const schedule = callback => {
    if (typeof requestIdleCallback === 'function') {
      requestIdleCallback(callback, { timeout: 1000 });
    } else {
      setTimeout(callback, 0);
    }
  };
  schedule(prepareFiles);

  $('unlock').addEventListener('submit', async event => {
    event.preventDefault();
    const submittedAt = performance.now();
    const password = $('password').value;
    $('password').value = '';
    $('submit').disabled = true;
    $('status').textContent = 'Gegevens ophalen en ontsleutelen…';

    try {
      if (!globalThis.crypto?.subtle) throw Error('Gebruik HTTPS of localhost.');

      const [bytes, files] = await prepareFiles();
      report('Ophalen voltooid na Ontgrendelen', submittedAt);
      if (!Array.isArray(files) || files.some(f => f.name === 'data/finance.rds')) {
        throw Error('Onveilige of ongeldige code-export.');
      }

      // Module import en ontsleuteling kunnen parallel plaatsvinden. De
      // wachtwoordcheck en het AES-GCM-protocol veranderen hiermee niet.
      const decryptStarted = performance.now();
      const moduleStarted = performance.now();
      const modulePromise = import('./shinylive/shinylive.js');
      // Ook bij een fout wachtwoord mag geen afwijzing van de import onbehandeld blijven.
      modulePromise.catch(() => {});
      let snapshot;
      try {
        snapshot = await decryptSnapshot(bytes, password);
      } catch {
        throw Error('Onjuist wachtwoord of beschadigd gegevensbestand.');
      }
      report('Ontsleuteling', decryptStarted);

      $('status').textContent = 'Grobben Finance starten…';
      const { runApp } = await modulePromise;
      report('ShinyLive-module beschikbaar', moduleStarted);

      // De app-files worden per start nieuw geleverd. Voeg het snapshot toe
      // zonder de vooraf opgehaalde app.json-array te veranderen.
      const startFiles = [
        ...files,
        { name: 'data/finance.rds', type: 'binary', content: snapshot }
      ];
      $('root').hidden = false;
      runApp($('root'), 'viewer', { startFiles, showHeaderBar: false }, 'r');
      $('gate').hidden = true;
      $('lock').hidden = false;
      report('ShinyLive gestart na Ontgrendelen', submittedAt);
      // Let op: dit meet het AANROEPEN van runApp, niet het gereedkomen
      // van webR of het Dashboard. De bestaande Dashboarddiagnose meet die fase.
    } catch (error) {
      $('status').textContent = error.message;
      $('submit').disabled = false;
      $('password').focus();
      console.warn('[GF unlock] Ontgrendelen mislukt:', error.message);
    }
  });

  $('lock').addEventListener('click', () => location.reload());
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
}
