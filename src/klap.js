import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { post, TapoError } from './http.js';

function hash(algorithm, ...parts) {
  const h = createHash(algorithm);
  for (const part of parts) h.update(part);
  return h.digest();
}
const digest = (...parts) => hash('sha256', ...parts);

// Les deux versions KLAP permettent de vérifier localement la preuve de
// l'appareil avant de lui envoyer la nôtre. Aucun essai de compte par défaut.
export class Klap {
  name = 'KLAP';
  constructor(ip, port, user, pass) {
    this.ip = ip;
    this.port = port;
    this.v2 = digest(hash('sha1', user), hash('sha1', pass));
    this.v1 = hash('md5', hash('md5', user), hash('md5', pass));
  }

  async login() {
    const local = randomBytes(16);
    const first = await post(this.ip, this.port, '/app/handshake1', local);
    if (first.status !== 200 || first.buf.length !== 48) throw new TapoError('unsupported');
    const remote = first.buf.subarray(0, 16);
    const proof = first.buf.subarray(16);
    let auth, reply;
    if (timingSafeEqual(digest(local, remote, this.v2), proof)) {
      auth = this.v2;
      reply = digest(remote, local, auth);
      this.name = 'KLAP 2';
    } else if (timingSafeEqual(digest(local, this.v1), proof)) {
      auth = this.v1;
      reply = digest(remote, auth);
      this.name = 'KLAP 1';
    } else {
      throw new TapoError('auth');
    }
    const cookies = first.headers['set-cookie'] || [];
    this.cookie = cookies.map((s) => s.split(';')[0]).find((s) => s.startsWith('TP_SESSIONID='));
    const second = await post(this.ip, this.port, '/app/handshake2', reply, { cookie: this.cookie });
    if (second.status !== 200) throw new TapoError('auth');

    const derive = (label) => digest(label, local, remote, auth);
    this.key = derive('lsk').subarray(0, 16);
    this.sign = derive('ldk').subarray(0, 28);
    this.iv = derive('iv').subarray(0, 16);
    this.seq = derive('iv').readInt32BE(28);
  }

  async send(method, params) {
    this.seq = (this.seq + 1) | 0;
    this.iv.writeInt32BE(this.seq, 12);
    const sign = (data) => digest(this.sign, this.iv.subarray(12), data);
    const enc = createCipheriv('aes-128-cbc', this.key, this.iv);
    const payload = JSON.stringify({ method, params, requestTimeMils: Date.now() });
    const ct = Buffer.concat([enc.update(payload), enc.final()]);
    const { status, buf } = await post(
      this.ip,
      this.port,
      '/app/request?seq=' + this.seq,
      Buffer.concat([sign(ct), ct]),
      { cookie: this.cookie },
    );
    if (status === 403 || status === 401) throw new TapoError('session');
    if (status !== 200) throw new TapoError('network');
    const response = buf.subarray(32);
    if (buf.length < 48 || response.length % 16 || !timingSafeEqual(sign(response), buf.subarray(0, 32))) {
      throw new TapoError('integrity');
    }
    const dec = createDecipheriv('aes-128-cbc', this.key, this.iv);
    return JSON.parse(Buffer.concat([dec.update(response), dec.final()]));
  }
}
