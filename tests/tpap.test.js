import assert from 'node:assert/strict';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  pbkdf2Sync,
  randomBytes,
} from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import test from 'node:test';
import { TapoClient } from '../src/tapo.js';
import { internals } from '../src/tpap.js';

const { add, neg, mul, G, M, N, ORDER, encodePt, decodePt, b2n } = internals;
const user = 'test@example.invalid';
const pass = 'fictif-é-123';
const salt = Buffer.from('Tapo TPAP test 1');
const iterations = 10000;
const b64 = (bytes) => bytes.toString('base64');
const un64 = (text) => Buffer.from(text, 'base64');

// Les primitives de courbe sont partagées. La prise calcule elle-même la
// preuve du client et le secret de session à partir de son vérificateur.
const verifier = pbkdf2Sync(user + '/' + pass, salt, iterations, 80, 'sha256');
const w0 = b2n(verifier.subarray(0, 40)) % ORDER;
const w1 = b2n(verifier.subarray(40)) % ORDER;
const mask = mul(w0, M);
const deviceMask = mul(w0, N);
const wBytes = Buffer.from(w0.toString(16).padStart(64, '0'), 'hex');

function beginExchange(params) {
  assert.equal(params.passcode_type, 'userpw');
  assert.ok(params.encryption.includes('aes_128_ccm'));
  assert.ok(params.cipher_suites.includes(1));
  assert.equal(un64(params.user_random).length, 32);
  const nonce = randomBytes(32);
  const y = (b2n(randomBytes(32)) % (ORDER - 1n)) + 1n;
  const deviceShare = encodePt(add(mul(y, G), deviceMask));
  const context = createHash('sha256')
    .update('PAKE V1')
    .update(un64(params.user_random))
    .update(nonce)
    .digest();

  function finish({ user_share, user_confirm }) {
    const clientShare = un64(user_share);
    const unmasked = add(decodePt(clientShare), neg(mask));
    const z = encodePt(mul(y, unmasked));
    const v = encodePt(mul((y * w1) % ORDER, G));
    const transcript = createHash('sha256');
    for (const field of [
      context,
      Buffer.alloc(0),
      Buffer.alloc(0),
      encodePt(M),
      encodePt(N),
      clientShare,
      deviceShare,
      z,
      v,
      wBytes,
    ]) {
      const length = Buffer.alloc(8);
      length.writeBigUInt64LE(BigInt(field.length));
      transcript.update(length).update(field);
    }
    const digest = transcript.digest();
    const confirm = Buffer.from(hkdfSync('sha256', digest, Buffer.alloc(64), 'ConfirmationKeys', 64));
    const check = createHmac('sha256', confirm.subarray(0, 32)).update(deviceShare).digest('base64');
    if (user_confirm !== check) return null;
    const secret = hkdfSync('sha256', digest, Buffer.alloc(32), 'SharedKey', 32);
    return {
      proof: createHmac('sha256', confirm.subarray(32)).update(clientShare).digest('base64'),
      key: hkdfSync('sha256', secret, 'tp-kdf-salt-aes128-key', 'tp-kdf-info-aes128-key', 16),
      iv: hkdfSync('sha256', secret, 'tp-kdf-salt-aes128-iv', 'tp-kdf-info-aes128-iv', 12),
    };
  }
  return {
    finish,
    reply: {
      dev_salt: b64(salt),
      dev_random: b64(nonce),
      dev_share: b64(deviceShare),
      iterations,
      cipher_suites: 1,
      encryption: 'aes_128_ccm',
    },
  };
}

async function setup(t, { password = pass, corruptProof, corruptTag, loseWriteReply } = {}) {
  const plug = { on: false, requests: [], logins: 0 };
  const errors = [];
  let exchange, session;
  let seq = 271;
  const token = randomBytes(16).toString('hex');

  async function handle(req, res) {
    assert.equal(req.method, 'POST');
    const parts = [];
    for await (const part of req) parts.push(part);
    const data = Buffer.concat(parts);
    if (req.url === '/') {
      const { method, params } = JSON.parse(data);
      assert.equal(method, 'login');
      res.setHeader('Content-Type', 'application/json');
      const reply = (result) => res.end(JSON.stringify({ error_code: 0, result }));
      if (params.sub_method === 'discover') {
        return reply({ tpap_preferred: true, tpap: { pake: [2] }, mac: '02-00-00-00-00-01' });
      }
      if (params.sub_method === 'pake_register') {
        plug.logins++;
        exchange = beginExchange(params);
        return reply(exchange.reply);
      }
      assert.equal(params.sub_method, 'pake_share');
      session = exchange.finish(params);
      if (!session) return res.end(JSON.stringify({ error_code: -1501 }));
      // Deux chaînes Base64 qui ne diffèrent que par la casse encodent des octets distincts.
      const proof = corruptProof
        ? session.proof.replace(/[A-Za-z]/, (c) => String.fromCharCode(c.charCodeAt(0) ^ 32))
        : session.proof;
      return reply({ sessionId: token, start_seq: seq, dev_confirm: proof });
    }

    assert.equal(req.url, '/stok=' + token + '/ds');
    assert.equal(data.readUInt32BE(), seq);
    const nonce = Buffer.from(session.iv).subarray(0, 8);
    const iv = Buffer.concat([nonce, data.subarray(0, 4)]);
    const decoder = createDecipheriv('aes-128-ccm', session.key, iv, { authTagLength: 16 });
    decoder.setAuthTag(data.subarray(-16));
    const { method, params } = JSON.parse(
      Buffer.concat([decoder.update(data.subarray(4, -16)), decoder.final()]),
    );
    plug.requests.push(method);
    let result = {};
    if (method === 'get_device_info') {
      result = { model: 'P110', device_id: 'test-tpap', device_on: plug.on };
    } else {
      assert.equal(method, 'set_device_info');
      assert.equal(typeof params.device_on, 'boolean');
      plug.on = params.device_on;
      if (loseWriteReply) return res.writeHead(403).end();
    }
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(0x80000000 + seq++);
    const encoder = createCipheriv('aes-128-ccm', session.key, Buffer.concat([nonce, counter]), {
      authTagLength: 16,
    });
    const body = encoder.update(JSON.stringify({ error_code: 0, result }));
    const end = encoder.final();
    const tag = encoder.getAuthTag();
    if (corruptTag) tag[0] ^= 1;
    res.setHeader('Content-Type', 'application/octet-stream');
    res.end(Buffer.concat([counter, body, end, tag]));
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((error) => {
      errors.push(error);
      res.writeHead(400).end();
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    if (errors.length) throw errors[0];
  });
  const client = new TapoClient({ ip: '127.0.0.1', port: server.address().port, user, pass: password });
  return { plug, client };
}

test('TPAP • lecture et commandes dans une même session SPAKE2+ et AES-128-CCM', async (t) => {
  const { plug, client } = await setup(t);
  const info = await client.getInfo();
  assert.equal(client.protocol, 'TPAP');
  assert.equal(info.model, 'P110');
  assert.equal(info.device_id, 'test-tpap');
  assert.equal(info.device_on, false);
  await client.setPower(true);
  assert.equal(plug.on, true);
  assert.equal((await client.getInfo()).device_on, true);
  await client.setPower(false);
  assert.equal(plug.on, false);
  assert.equal((await client.getInfo()).device_on, false);
  assert.equal(plug.logins, 1);
});

test('TPAP • des identifiants erronés interrompent la connexion avant toute commande', async (t) => {
  const { plug, client } = await setup(t, { password: 'incorrect' });
  await assert.rejects(client.getInfo(), { kind: 'auth' });
  assert.equal(plug.logins, 1);
  assert.deepEqual(plug.requests, []);
});

test('TPAP • rejet de la preuve de la prise même si seule la casse Base64 diffère', async (t) => {
  const { plug, client } = await setup(t, { corruptProof: true });
  await assert.rejects(client.getInfo(), (e) => ['auth', 'integrity'].includes(e.kind));
  assert.deepEqual(plug.requests, []);
});

test('TPAP • rejet d’une réponse dont le code d’authentification est altéré', async (t) => {
  const { plug, client } = await setup(t, { corruptTag: true });
  await assert.rejects(client.getInfo(), { kind: 'integrity' });
  assert.equal(plug.logins, 1);
});

test('TPAP • aucune répétition d’une commande si la confirmation est perdue', async (t) => {
  const { plug, client } = await setup(t, { loseWriteReply: true });
  await client.getInfo();
  await assert.rejects(client.setPower(true), { kind: 'session' });
  assert.equal(plug.on, true);
  assert.equal(plug.logins, 1);
  assert.deepEqual(plug.requests, ['get_device_info', 'set_device_info']);
  assert.equal((await client.getInfo()).device_on, true);
  assert.equal(plug.logins, 2);
});
