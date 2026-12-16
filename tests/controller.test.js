import test from 'node:test';
import assert from 'node:assert/strict';
import { Account, makeEnvelope } from '../src/account.js';
import { Controller, isLocal } from '../src/controller.js';
import { TapoError } from '../src/http.js';

const login = { user: 'test@example.invalid', pass: 'fictif-é-123' };
const form = { type: 'save', ip: '192.168.1.42', mode: 'toggle', remember: true };
const key = (id = 'a') => ({
  id,
  alerts: 0,
  setImage(src) {
    this.image = src;
  },
  showAlert() {
    this.alerts++;
  },
  setSettings(data) {
    this.settings = data;
  },
});

async function setup() {
  let secret;
  const vault = {
    getPassword: async () => secret,
    setPassword: async (value) => {
      secret = value;
    },
    deletePassword: async () => {
      secret = undefined;
    },
  };
  const account = new Account();
  await account.load(() => vault);
  const state = { device_id: 'sim-110', model: 'P110', device_on: false };
  const calls = [];
  const plug = {
    protocol: 'KLAP 2',
    async getInfo() {
      calls.push('get');
      return { ...state };
    },
    async setPower(on) {
      calls.push(on);
      state.device_on = on;
    },
  };
  const ctrl = new Controller(
    account,
    () => {},
    () => plug,
  );
  const a = key();
  await ctrl.appear(a);
  const save = (fields = {}, action = a) => ctrl.configure(action, { ...form, ...fields }, () => login);
  return { a, account, calls, ctrl, plug, save, state, vault };
}

test('Limitation du réseau aux trois plages IPv4 privées', () => {
  for (const ip of ['10.0.0.2', '172.16.0.1', '172.31.255.2', '192.168.0.17']) assert.ok(isLocal(ip));
  for (const ip of [
    null,
    '',
    '127.0.0.1',
    'localhost',
    '192.168.1.1:80',
    '172.15.0.8',
    '172.32.0.8',
    '10.0.0.301',
    '0.0.0.0',
    '224.0.0.1',
    '169.254.169.254',
    '8.8.8.8',
    '::1',
    '192.168.00.1',
  ])
    assert.ok(!isLocal(ip));
});

test('Chiffrement Web Crypto compatible avec le plugin et rejet des données corrompues', async () => {
  const { publicKey, open } = await makeEnvelope();
  const key = await crypto.subtle.importKey('jwk', publicKey, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, [
    'encrypt',
  ]);
  const bytes = Buffer.from(
    await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, Buffer.from(JSON.stringify(login))),
  );
  assert.deepEqual(open(bytes.toString('base64')), login);
  bytes[8] ^= 1;
  assert.throws(() => open(bytes.toString('base64')), { kind: 'account' });
});

test('Association en lecture seule, coffre partagé, aucun secret dans le profil et oubli', async () => {
  const { a, account, ctrl, calls, save, vault } = await setup();
  const reply = await save();
  assert.equal(reply.type, 'saved');
  assert.equal(reply.stored, true);
  assert.deepEqual(calls, ['get']);
  assert.deepEqual(Object.keys(a.settings).sort(), ['fingerprint', 'ip', 'mode']);
  assert.ok(!JSON.stringify(reply).includes(login.user));
  assert.ok(!JSON.stringify(reply).includes(login.pass));
  const other = new Account();
  await other.load(() => vault);
  assert.deepEqual(other.value, login);
  assert.equal(a.image, 'imgs/off.svg');
  await ctrl.configure(a, { type: 'forget' });
  assert.equal(await vault.getPassword(), undefined);
  assert.equal(account.value, undefined);
  assert.equal(a.image, 'imgs/setup.svg');
  await ctrl.press(a);
  assert.equal(a.alerts, 1);
  assert.deepEqual(calls, ['get']);
});

test('Le mode temporaire n’écrit pas dans le coffre, même si ce dernier est verrouillé', async () => {
  const { a, account, save, vault } = await setup();
  vault.setPassword = async () => {
    throw Error('locked');
  };
  assert.equal((await save()).type, 'error');
  assert.equal(account.value, undefined);
  assert.equal(a.settings, undefined);
  const reply = await save({ remember: false });
  assert.equal(reply.type, 'saved');
  assert.equal(reply.stored, false);
  assert.deepEqual(account.value, login);
  assert.equal(await vault.getPassword(), undefined);
});

test('Basculer relit la prise et vérifie le changement. Les touches de la même prise restent synchronisées', async () => {
  const { a, ctrl, calls, state, save } = await setup();
  await save();
  const b = key('b');
  await ctrl.appear(b, { ...a.settings, mode: 'on' });
  calls.length = 0;
  state.device_on = true;
  await ctrl.press(a);
  assert.deepEqual(calls, ['get', false, 'get']);
  assert.equal(b.image, 'imgs/off.svg');
  await ctrl.press(b);
  assert.equal(a.image, 'imgs/on.svg');
  calls.length = 0;
  await ctrl.press(b);
  assert.deepEqual(calls, ['get']);
  state.device_on = false;
  await ctrl.poll();
  assert.equal(a.image, 'imgs/off.svg');
  assert.equal(b.image, 'imgs/off.svg');
  assert.deepEqual(calls, ['get', 'get']);
  ctrl.remove('a');
  ctrl.remove('b');
  await ctrl.poll();
  assert.equal(calls.length, 2);
});

test('Deux pressions simultanées sur une même touche ne commutent la prise qu’une fois', async () => {
  const { a, ctrl, calls, save } = await setup();
  await save();
  await Promise.all([ctrl.press(a), ctrl.press(a)]);
  assert.deepEqual(calls, ['get', 'get', true, 'get']);
});

test('Blocage des commandes si l’adresse IP change de propriétaire', async () => {
  const { a, ctrl, calls, state, save } = await setup();
  await save();
  state.device_id = 'autre-prise';
  await ctrl.press(a);
  assert.equal(a.image, 'imgs/offline.svg');
  assert.equal(a.alerts, 1);
  assert.deepEqual(calls, ['get', 'get']);
});

test('Une touche retirée durant la lecture ne déclenche pas la commande en attente', async () => {
  const { a, ctrl, state, calls, save, plug } = await setup();
  await save();
  plug.getInfo = async () => {
    ctrl.remove(a.id);
    return state;
  };
  await ctrl.press(a);
  assert.deepEqual(calls, ['get']);
  assert.equal(state.device_on, false);
});

test('Erreur d’authentification, arrêt des tentatives automatiques et reprise manuelle', async () => {
  const { a, ctrl, save, plug } = await setup();
  await save();
  const read = plug.getInfo;
  let attempts = 0;
  plug.getInfo = async () => {
    attempts++;
    throw new TapoError('auth');
  };
  await ctrl.poll();
  await ctrl.poll();
  assert.equal(attempts, 1);
  assert.equal(a.image, 'imgs/offline.svg');
  plug.getInfo = read;
  assert.equal((await save()).type, 'saved');
  assert.equal(a.image, 'imgs/off.svg');
});

test('Une prise sans état marche / arrêt ne remplace ni les réglages ni le compte', async () => {
  const { a, account, save, plug, vault } = await setup();
  plug.getInfo = async () => ({ model: 'P300', device_id: 'strip' });
  assert.equal((await save()).type, 'error');
  assert.equal(a.settings, undefined);
  assert.equal(account.value, undefined);
  assert.equal(await vault.getPassword(), undefined);
});
