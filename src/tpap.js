// Adapté de tapo-lan 1.0.0 par Lando (MIT), basé sur
// raymondlo84/tapo-tpap-client. Voir LICENSE-tapo-lan.txt dans le plugin.
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { post, TapoError } from './http.js';
const pbkdf2 = promisify(crypto.pbkdf2);
const hash = (alg, ...d) => crypto.createHash(alg).update(Buffer.concat(d)).digest();
const hex = (alg, s) => crypto.createHash(alg).update(s).digest('hex');
const hkdf = (alg, ikm, salt, info, len) => Buffer.from(crypto.hkdfSync(alg, ikm, salt, info, len));
const xor = (a, b) => Buffer.from(a.map((v, i) => v ^ b[i]));

// TPAP (SPAKE2+ sur P-256)
// ============================================================================
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const G = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};
const mod = (a, m = P) => ((a % m) + m) % m;
const inv = (a) => {
  let [r0, r1, s0, s1] = [mod(a), P, 1n, 0n];
  while (r1) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0);
};
const add = (p, q) => {
  if (!p) return q;
  if (!q) return p;
  if (p.x === q.x && mod(p.y + q.y) === 0n) return null;
  const l = p.x === q.x ? mod((3n * p.x * p.x - 3n) * inv(2n * p.y)) : mod((q.y - p.y) * inv(q.x - p.x));
  const x = mod(l * l - p.x - q.x);
  return { x, y: mod(l * (p.x - x) - p.y) };
};
const mul = (k, p) => {
  let r = null;
  k = mod(k, ORDER);
  for (; k > 0n; k >>= 1n, p = add(p, p)) if (k & 1n) r = add(r, p);
  return r;
};
const neg = (p) => ({ x: p.x, y: mod(-p.y) });
const b2n = (b) => BigInt('0x' + (b.toString('hex') || '0'));
const n2b = (n, len) => Buffer.from(n.toString(16).padStart(len * 2, '0'), 'hex');
const decodePt = (buf) => {
  const u = crypto.ECDH.convertKey(buf, 'prime256v1', undefined, undefined, 'uncompressed');
  return { x: b2n(u.subarray(1, 33)), y: b2n(u.subarray(33, 65)) };
};
const encodePt = (p) => Buffer.concat([Buffer.from([4]), n2b(p.x, 32), n2b(p.y, 32)]);
const M = decodePt(Buffer.from('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f', 'hex'));
const N = decodePt(Buffer.from('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49', 'hex'));
const l8 = (b) => {
  const h = Buffer.alloc(8);
  h.writeBigUInt64LE(BigInt(b.length));
  return Buffer.concat([h, b]);
};
const encodeW = (w) => {
  const h = w.toString(16),
    u = Buffer.from(h.length % 2 ? '0' + h : h, 'hex');
  return u.length % 2 && u[0] & 0x80 ? Buffer.concat([Buffer.from([0]), u]) : u;
};
const cmac = (key, msg) => {
  // AES-CMAC (RFC 4493)
  const alg = `aes-${key.length * 8}-ecb`;
  const enc = (b) => {
    const c = crypto.createCipheriv(alg, key, null);
    c.setAutoPadding(false);
    return Buffer.concat([c.update(b), c.final()]);
  };
  const dbl = (b) => {
    const o = Buffer.alloc(16);
    for (let i = 0; i < 16; i++) o[i] = (b[i] << 1) | (i < 15 ? b[i + 1] >> 7 : 0);
    if (b[0] & 0x80) o[15] ^= 0x87;
    return o;
  };
  const k1 = dbl(enc(Buffer.alloc(16))),
    k2 = dbl(k1);
  const n = Math.max(1, Math.ceil(msg.length / 16)),
    full = msg.length > 0 && msg.length % 16 === 0;
  const last = Buffer.alloc(16);
  msg.copy(last, 0, (n - 1) * 16);
  if (!full) last[msg.length - (n - 1) * 16] = 0x80;
  let x = Buffer.alloc(16);
  for (let i = 0; i < n - 1; i++) x = enc(xor(x, msg.subarray(i * 16, i * 16 + 16)));
  return enc(xor(x, xor(last, full ? k1 : k2)));
};
const CIPHERS = {
  aes_128_ccm: { node: 'aes-128-ccm', tag: 'aes128', kl: 16 },
  aes_256_ccm: { node: 'aes-256-ccm', tag: 'aes256', kl: 32 },
  chacha20_poly1305: { node: 'chacha20-poly1305', tag: 'chacha20', kl: 32 },
};
function buildCred(extra, user, pw, mac12) {
  if (!extra || !Object.keys(extra).length) return user ? `${user}/${pw}` : pw;
  const t = (extra.type || '').toLowerCase(),
    p = extra.params || {};
  if (t === 'password_shadow') {
    const pid = +(p.passwd_id || 0);
    if (pid === 2) return hex('sha1', pw);
    if (pid === 3 && user && mac12.length === 12)
      return hex('sha1', hex('md5', user) + '_' + mac12.match(/../g).join(':').toUpperCase());
    return pw;
  }
  if (t === 'password_sha_with_salt') {
    const name = +(p.sha_name ?? -1) === 0 ? 'admin' : 'user';
    try {
      return hex('sha256', name + Buffer.from(p.sha_salt || '', 'base64').toString() + pw);
    } catch {
      return pw;
    }
  }
  return user ? `${user}/${pw}` : pw;
}

export class Tpap {
  constructor(ip, port, user, pass, info) {
    Object.assign(this, { ip, port, user, pass, name: 'TPAP' });
    this.mac = (info?.mac || '').replace(/[-:]/g, '');
    this.pake = info?.tpap?.pake || [];
  }

  async #login(params) {
    const r = await post(this.ip, this.port, '/', { method: 'login', params }, { json: true, timeout: 6000 });
    if (r.status !== 200) throw new TapoError('auth');
    const j = JSON.parse(r.buf);
    if (j.error_code) throw new TapoError('auth');
    return j.result;
  }

  async login() {
    const ptype = this.pake.includes(0)
      ? 'default_userpw'
      : this.pake.includes(3) && !this.pake.includes(2)
        ? 'shared_token'
        : 'userpw';
    const ur = crypto.randomBytes(32);
    const r = await this.#login({
      sub_method: 'pake_register',
      username: hex('md5', 'admin'),
      user_random: ur.toString('base64'),
      cipher_suites: [1],
      encryption: ['aes_128_ccm', 'chacha20_poly1305', 'aes_256_ccm'],
      passcode_type: ptype,
      stok: null,
    });
    const st = +(r.cipher_suites || 2),
      iters = +(r.iterations || 10000);
    this.cipherId = (r.encryption || 'aes_128_ccm').toLowerCase().replace(/-/g, '_');
    const c = CIPHERS[this.cipherId];
    if (!Object.hasOwn(CIPHERS, this.cipherId) || !Number.isSafeInteger(iters) || iters < 1 || iters > 500000)
      throw new TapoError('unsupported');
    const halg = [2, 4, 5, 7, 9].includes(st) ? 'sha512' : 'sha256';
    const useCmac = st === 8 || st === 9,
      dlen = halg === 'sha512' ? 64 : 32,
      ml = useCmac ? 16 : 32;

    const cred = buildCred(r.extra_crypt, this.user, this.pass, this.mac);
    const ab = await pbkdf2(Buffer.from(cred), Buffer.from(r.dev_salt, 'base64'), iters, 80, 'sha256');
    const w = mod(b2n(ab.subarray(0, 40)), ORDER),
      h = mod(b2n(ab.subarray(40)), ORDER);
    const x = (b2n(crypto.randomBytes(32)) % (ORDER - 1n)) + 1n;

    const L = add(mul(x, G), mul(w, M)),
      R = decodePt(Buffer.from(r.dev_share, 'base64'));
    const Rp = add(R, neg(mul(w, N)));
    const Lenc = encodePt(L),
      Renc = encodePt(R);
    const ctx = hash(halg, Buffer.from('PAKE V1'), ur, Buffer.from(r.dev_random, 'base64'));
    const T = hash(
      halg,
      ...[
        ctx,
        Buffer.alloc(0),
        Buffer.alloc(0),
        encodePt(M),
        encodePt(N),
        Lenc,
        Renc,
        encodePt(mul(x, Rp)),
        encodePt(mul(h, Rp)),
        encodeW(w),
      ].map(l8),
    );
    const conf = hkdf(halg, T, Buffer.alloc(ml * 2), 'ConfirmationKeys', ml * 2);
    const shared = hkdf(halg, T, Buffer.alloc(dlen), 'SharedKey', dlen);
    const macFn = (k, d) => (useCmac ? cmac(k, d) : crypto.createHmac(halg, k).update(d).digest());

    const s = await this.#login({
      sub_method: 'pake_share',
      user_share: Lenc.toString('base64'),
      user_confirm: macFn(conf.subarray(0, ml), Renc).toString('base64'),
    });
    const received = Buffer.from(s.dev_confirm || '', 'base64');
    const expected = macFn(conf.subarray(ml), Lenc);
    if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected))
      throw new TapoError('auth');
    this.session = s.sessionId || s.stok || '';
    if (!/^[a-zA-Z0-9._~+=-]{1,256}$/.test(this.session)) throw new TapoError('unsupported');
    this.seq = Number(s.start_seq ?? 1);
    if (!Number.isSafeInteger(this.seq)) throw new TapoError('unsupported');
    this.key = hkdf(halg, shared, `tp-kdf-salt-${c.tag}-key`, `tp-kdf-info-${c.tag}-key`, c.kl);
    this.nonce = hkdf(halg, shared, `tp-kdf-salt-${c.tag}-iv`, `tp-kdf-info-${c.tag}-iv`, 12);
  }

  #aead(dec, seq, data) {
    const iv = Buffer.from(this.nonce);
    iv.writeUInt32BE(seq >>> 0, 8);
    const alg = CIPHERS[this.cipherId].node,
      opt = { authTagLength: 16 };
    if (!dec) {
      const c = crypto.createCipheriv(alg, this.key, iv, opt);
      return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]);
    }
    const d = crypto.createDecipheriv(alg, this.key, iv, opt);
    d.setAuthTag(data.subarray(-16));
    return Buffer.concat([d.update(data.subarray(0, -16)), d.final()]);
  }

  async send(method, params) {
    const s = Buffer.alloc(4);
    s.writeUInt32BE(this.seq >>> 0);
    const ct = this.#aead(false, this.seq, Buffer.from(JSON.stringify({ method, params: params || {} })));
    const r = await post(this.ip, this.port, `/stok=${this.session}/ds`, Buffer.concat([s, ct]), {
      timeout: 6000,
    });
    if (r.status !== 200 || r.buf.length < 20) throw new TapoError('session');
    let plain;
    try {
      plain = this.#aead(true, r.buf.readUInt32BE(0), r.buf.subarray(4));
    } catch {
      throw new TapoError('integrity');
    }
    this.seq++;
    return JSON.parse(plain);
  }
}

export const internals = { mul, add, neg, G, M, N, ORDER, encodePt, decodePt, b2n };
