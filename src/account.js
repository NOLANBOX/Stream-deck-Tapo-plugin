import { generateKeyPair, privateDecrypt } from 'node:crypto';
import { createRequire } from 'node:module';
import { promisify } from 'node:util';
import { TapoError } from './http.js';

// Un nouveau jeu de clés à chaque démarrage. Aucun mot de passe en clair
// dans les événements de l'inspecteur, les réglages ou les journaux du SDK.
export async function makeEnvelope() {
  const { publicKey, privateKey } = await promisify(generateKeyPair)('rsa', { modulusLength: 3072 });
  return {
    publicKey: publicKey.export({ format: 'jwk' }),
    open(sealed) {
      try {
        if (typeof sealed !== 'string' || sealed.length !== 512) throw new Error();
        const raw = privateDecrypt({ key: privateKey, oaepHash: 'sha256' }, Buffer.from(sealed, 'base64'));
        try {
          return credentials(JSON.parse(raw));
        } finally {
          raw.fill(0);
        }
      } catch {
        throw new TapoError('account');
      }
    },
  };
}

function credentials(value) {
  const { user, pass } = value || {};
  if (typeof user !== 'string' || !user.trim() || typeof pass !== 'string' || !pass) {
    throw new TapoError('account');
  }
  return { user: user.trim(), pass };
}

function nativeEntry() {
  const load = createRequire(import.meta.url);
  const target = process.platform + '-' + process.arch + (process.platform === 'win32' ? '-msvc' : '');
  const { AsyncEntry } = load('./keyring.' + target + '.node');
  return new AsyncEntry('com.nolanbox.tapo', 'Tapo');
}

export class Account {
  #entry;
  #value;
  #available = false;
  #stored = false;

  async load(create = nativeEntry) {
    try {
      this.#entry = create();
      const saved = await this.#entry.getPassword();
      if (saved) {
        this.#value = credentials(JSON.parse(saved));
        this.#stored = true;
      }
      this.#available = true;
    } catch {
      // Si le système refuse l'accès, seul le mode temporaire est proposé.
      this.#available = false;
    }
  }

  get value() {
    return this.#value;
  }
  get status() {
    return { hasAccount: !!this.#value, stored: this.#stored, canStore: this.#available };
  }

  async use(value, remember) {
    const next = credentials(value);
    if (remember) {
      try {
        if (!this.#available) throw new Error();
        await this.#entry.setPassword(JSON.stringify(next));
      } catch {
        throw new TapoError('vault');
      }
    }
    this.#stored = remember;
    this.#value = next;
  }

  async forget() {
    if (this.#stored) {
      try {
        await this.#entry.deletePassword();
      } catch {
        throw new TapoError('vaultDelete');
      }
    }
    this.#stored = false;
    this.#value = undefined;
  }
}
