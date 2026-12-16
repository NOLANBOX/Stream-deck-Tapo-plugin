import assert from 'node:assert/strict';
import test from 'node:test';
import { TapoClient } from '../src/tapo.js';
import { startPlug } from './fake-plug.js';

async function setup(t, overrides = {}) {
  const plug = await startPlug();
  t.after(() => plug.close());
  const { port, user, pass } = plug;
  const client = new TapoClient({ ip: '127.0.0.1', port, user, pass, ...overrides });
  return { plug, client };
}

test('KLAP v2 • authentification, lecture et commandes dans une même session chiffrée', async (t) => {
  const { plug, client } = await setup(t);
  const initial = await client.getInfo();
  assert.equal(initial.model, 'P110');
  assert.equal(initial.device_id, 'test-110');
  assert.equal(initial.device_on, false);

  await client.setPower(true);
  assert.equal(plug.on, true);
  assert.equal((await client.getInfo()).device_on, true);
  await client.setPower(false);
  assert.equal(plug.on, false);
  assert.equal((await client.getInfo()).device_on, false);
  assert.equal(plug.handshakes, 1);
});

test('KLAP v2 • des identifiants erronés interrompent la connexion avant toute commande', async (t) => {
  const { plug, client } = await setup(t, { pass: 'incorrect' });
  await assert.rejects(client.getInfo(), { kind: 'auth' });
  assert.equal(plug.handshakes, 1);
  assert.deepEqual(plug.requests, []);
});

test('KLAP v2 • rejet d’une réponse chiffrée dont seule la signature est altérée', async (t) => {
  const { plug, client } = await setup(t);
  plug.corruptNextReply();
  await assert.rejects(client.getInfo(), { kind: 'integrity' });
});

test('KLAP v2 • renouvellement de session après une réponse HTTP 403', async (t) => {
  const { plug, client } = await setup(t);
  await client.getInfo();
  plug.expireSession();
  assert.equal((await client.getInfo()).device_on, false);
  assert.equal(plug.handshakes, 2);
  assert.deepEqual(plug.requests, ['get_device_info', 'get_device_info']);
});

test('KLAP v1 • reconnaissance du protocole et changement d’état', async (t) => {
  const plug = await startPlug(1);
  t.after(() => plug.close());
  const { port, user, pass } = plug;
  const client = new TapoClient({ ip: '127.0.0.1', port, user, pass });
  assert.equal((await client.getInfo()).device_on, false);
  assert.equal(client.protocol, 'KLAP 1');
  await client.setPower(true);
  assert.equal(plug.on, true);
});
