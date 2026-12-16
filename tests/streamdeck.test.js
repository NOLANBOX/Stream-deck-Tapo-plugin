import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { on, once } from 'node:events';
import { existsSync } from 'node:fs';
import test from 'node:test';
import { WebSocketServer } from 'ws';

const cwd = new URL('../com.nolanbox.tapo.sdPlugin/', import.meta.url);
const entry = existsSync(new URL('bin/plugin.js', cwd)) ? 'bin/plugin.js' : '../src/plugin.js';

test('Stream Deck • inscription, touche vierge et validation des réglages', async (t) => {
  if (process.platform !== 'linux') return t.skip('Test isolé du coffre Windows et macOS sous Linux.');
  if (!existsSync(new URL(entry, cwd))) return t.skip('Lancer npm run build avant ce test.');

  const server = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  t.after(() => {
    for (const ws of server.clients) ws.terminate();
    server.close();
  });
  await once(server, 'listening');
  const { port } = server.address();
  const context = 'test-key';
  const device = 'test-deck';
  const action = 'com.nolanbox.tapo.power';
  const info = {
    application: { language: 'fr', platform: 'windows', platformVersion: '10', version: '6.6.0.0' },
    plugin: { uuid: 'com.nolanbox.tapo', version: '1.0.0.0' },
    devices: [{ id: device, name: 'Stream Deck', type: 0, size: { rows: 3, columns: 5 } }],
    devicePixelRatio: 1,
  };

  // Seul le WebSocket de test est autorisé. Toute tentative de connexion à
  // l’adresse saisie arrête le processus avant la première émission TCP.
  const guard = `
    import { Socket } from 'node:net';
    const connect = Socket.prototype.connect;
    Socket.prototype.connect = function (...args) {
      const options = Array.isArray(args[0]) ? args[0][0] : args[0];
      if (options.host !== '127.0.0.1' || Number(options.port) !== ${port}) process.exit(77);
      return connect.apply(this, args);
    };
  `;
  const child = spawn(
    process.execPath,
    [
      '--no-addons',
      '--import',
      'data:text/javascript,' + encodeURIComponent(guard),
      entry,
      '-port',
      String(port),
      '-pluginUUID',
      'test-instance',
      '-registerEvent',
      'registerPlugin',
      '-info',
      JSON.stringify(info),
    ],
    { cwd, stdio: ['ignore', 'ignore', 'inherit'] },
  );
  t.after(() => child.kill());
  const stopped = new AbortController();
  child.once('error', (error) => stopped.abort(error));
  child.once('exit', (code) =>
    stopped.abort(
      new Error(code === 77 ? 'Connexion réseau imprévue' : 'Arrêt du plugin avec le code ' + code),
    ),
  );
  const signal = AbortSignal.any([stopped.signal, AbortSignal.timeout(10000)]);
  const [ws] = await once(server, 'connection', { signal });
  const messages = on(ws, 'message', { signal });
  t.after(() => messages.return());
  const send = (event, payload) => ws.send(JSON.stringify({ event, action, context, device, payload }));
  async function receive(event, type) {
    while (true) {
      const {
        value: [body],
      } = await messages.next();
      const message = JSON.parse(body);
      assert.notEqual(message.event, 'setSettings');
      assert.notEqual(message.event, 'setGlobalSettings');
      if (message.event !== event || (type && message.payload?.type !== type)) continue;
      if (event !== 'registerPlugin') assert.equal(message.context, context);
      return message;
    }
  }

  assert.equal((await receive('registerPlugin')).uuid, 'test-instance');
  const key = {
    controller: 'Keypad',
    coordinates: { column: 0, row: 0 },
    isInMultiAction: false,
    settings: {},
    state: 0,
  };
  send('willAppear', key);
  assert.equal((await receive('setImage')).payload.image, 'imgs/setup.svg');
  send('keyDown', key);
  await receive('showAlert');
  send('propertyInspectorDidAppear');
  send('sendToPlugin', { type: 'hello' });
  const { payload } = await receive('sendToPropertyInspector', 'init');
  assert.equal(payload.hasAccount, false);
  assert.equal(createPublicKey({ format: 'jwk', key: payload.publicKey }).asymmetricKeyType, 'rsa');
  assert.equal(payload.publicKey.d, undefined);
  send('sendToPlugin', { type: 'save', ip: '8.8.8.8', mode: 'toggle' });
  const error = await receive('sendToPropertyInspector', 'error');
  assert.ok(error.payload.message?.trim());
});
