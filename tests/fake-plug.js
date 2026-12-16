import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';

function digest(algorithm, ...parts) {
  const hash = createHash(algorithm);
  for (const part of parts) hash.update(part);
  return hash.digest();
}

const sha256 = (...parts) => digest('sha256', ...parts);

// L’émulateur ne réutilise aucun code du client. Il vérifie les deux étapes
// d’authentification, le numéro de séquence et la signature avant chaque lecture.
export async function startPlug(version = 2) {
  const user = 'test@example.invalid';
  const pass = 'fictif-é-123';
  const auth =
    version === 1
      ? digest('md5', digest('md5', user), digest('md5', pass))
      : sha256(digest('sha1', user), digest('sha1', pass));
  const errors = [];
  const requests = [];
  let on = false;
  let handshakes = 0;
  let authenticated = false;
  let cookie, proof, key, ivSeed, signingKey, sequence;
  let expired = false;
  let corrupt = false;

  async function handle(req, res) {
    assert.equal(req.method, 'POST');
    const url = new URL(req.url, 'http://localhost');
    const parts = [];
    for await (const part of req) parts.push(part);
    const body = Buffer.concat(parts);

    if (url.pathname === '/') {
      const { method, params } = JSON.parse(body);
      assert.equal(method, 'login');
      assert.equal(params.sub_method, 'discover');
      res.setHeader('Content-Type', 'application/json');
      return res.end(JSON.stringify({ error_code: 0, result: { tpap_preferred: false } }));
    }

    res.setHeader('Content-Type', 'application/octet-stream');
    if (url.pathname === '/app/handshake1') {
      assert.equal(body.length, 16);
      authenticated = false;
      handshakes++;
      const remote = randomBytes(16);
      cookie = 'TP_SESSIONID=' + randomBytes(12).toString('hex');
      res.setHeader('Set-Cookie', ['TIMEOUT=86400; Path=/', cookie + '; Path=/; HttpOnly']);
      proof = version === 1 ? sha256(remote, auth) : sha256(remote, body, auth);
      key = sha256('lsk', body, remote, auth).subarray(0, 16);
      signingKey = sha256('ldk', body, remote, auth).subarray(0, 28);
      ivSeed = sha256('iv', body, remote, auth);
      sequence = ivSeed.readInt32BE(28);
      return res.end(
        Buffer.concat([remote, version === 1 ? sha256(body, auth) : sha256(body, remote, auth)]),
      );
    }

    assert.equal(req.headers.cookie, cookie);
    if (url.pathname === '/app/handshake2') {
      assert.deepEqual(body, proof);
      authenticated = true;
      return res.end();
    }

    assert.equal(url.pathname, '/app/request');
    assert.ok(authenticated);
    if (expired) {
      expired = false;
      authenticated = false;
      return res.writeHead(403).end();
    }

    sequence = (sequence + 1) | 0;
    assert.equal(url.searchParams.get('seq'), String(sequence));
    const seq = Buffer.alloc(4);
    seq.writeInt32BE(sequence);
    const iv = Buffer.concat([ivSeed.subarray(0, 12), seq]);
    const payload = body.subarray(32);
    assert.deepEqual(body.subarray(0, 32), sha256(signingKey, seq, payload));
    const decoder = createDecipheriv('aes-128-cbc', key, iv);
    const { method, params } = JSON.parse(Buffer.concat([decoder.update(payload), decoder.final()]));
    requests.push(method);

    const result = {};
    if (method === 'get_device_info') {
      Object.assign(result, { model: 'P110', device_id: 'test-110', device_on: on });
    } else {
      assert.equal(method, 'set_device_info');
      assert.equal(typeof params.device_on, 'boolean');
      on = params.device_on;
    }

    const encoder = createCipheriv('aes-128-cbc', key, iv);
    const reply = JSON.stringify({ error_code: 0, result });
    const encrypted = Buffer.concat([encoder.update(reply), encoder.final()]);
    const signature = sha256(signingKey, seq, encrypted);
    if (corrupt) {
      signature[0] ^= 1;
      corrupt = false;
    }
    res.end(Buffer.concat([signature, encrypted]));
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((error) => {
      errors.push(error);
      res.writeHead(400).end();
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    port: server.address().port,
    user,
    pass,
    requests,
    get on() {
      return on;
    },
    get handshakes() {
      return handshakes;
    },
    expireSession() {
      expired = true;
    },
    corruptNextReply() {
      corrupt = true;
    },
    async close() {
      await new Promise((resolve) => server.close(resolve));
      if (errors.length) throw errors[0];
    },
  };
}
