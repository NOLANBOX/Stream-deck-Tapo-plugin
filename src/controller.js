import { createHash } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { TapoError } from './http.js';
import { TapoClient } from './tapo.js';

const messages = {
  ip: 'Indiquez une adresse IPv4 privée, par exemple 192.168.1.42.',
  account: 'Saisissez les identifiants du compte TP-Link associé à la prise.',
  auth: 'Connexion refusée. Vérifiez le compte TP-Link, les majuscules et la compatibilité des applications tierces dans Tapo Lab.',
  vault:
    'Le coffre du système est inaccessible. Décochez la mémorisation pour utiliser cette session uniquement.',
  vaultDelete: 'Impossible d’effacer le compte. Déverrouillez le coffre du système puis réessayez.',
  network: 'Appareil injoignable. Vérifiez son adresse IP, son alimentation et le réseau local.',
  integrity: 'Réponse non authentifiée. Vérifiez l’adresse de la prise et réessayez.',
  mismatch: 'L’appareil a changé à cette adresse. Vérifiez son IP puis associez-le à nouveau.',
  unsupported: 'Cet appareil ne répond pas en KLAP ou TPAP, ou ne propose pas de commande marche / arrêt.',
  device: 'La prise a refusé la commande. Vérifiez son état dans Tapo.',
  uncertain: 'Changement non confirmé. Vérifiez l’état de la prise dans Tapo.',
  busy: 'Une opération est déjà en cours. Réessayez dans quelques secondes.',
};
const explain = (err) =>
  messages[err?.kind] || 'Communication impossible. Vérifiez la prise et son micrologiciel.';

export function isLocal(ip) {
  if (typeof ip !== 'string' || !isIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function check(ip, mode) {
  if (!isLocal(ip)) throw new TapoError('ip');
  if (!['toggle', 'on', 'off'].includes(mode)) throw new TapoError('device');
}

function infoFor(info, fingerprint) {
  const id = info?.device_id || info?.mac;
  if (typeof id !== 'string' || !id || typeof info.device_on !== 'boolean')
    throw new TapoError('unsupported');
  const hash = createHash('sha256').update(id).digest('hex');
  if (fingerprint && hash !== fingerprint) throw new TapoError('mismatch');
  const model = String(info.model || 'Tapo')
    .replace(/[^a-zA-Z0-9 .()-]/g, '')
    .slice(0, 24);
  return { fingerprint: hash, on: info.device_on, model };
}

// Un seul échange à la fois par IP, y compris entre deux touches différentes.
// Les requêtes d'état sont regroupées et ignorées si l'appareil est déjà occupé.
export class Controller {
  #keys = new Map();
  #sessions = new Map();
  #jobs = new Map();
  #blocked = new Set();
  #editing = false;
  #account;
  #client;
  #notify;

  constructor(account, notify, client = (options) => new TapoClient(options)) {
    this.#account = account;
    this.#notify = notify;
    this.#client = client;
  }

  #queue(ip, operation) {
    const last = this.#jobs.get(ip) || Promise.resolve();
    const job = last.catch(() => {}).then(operation);
    this.#jobs.set(ip, job);
    return job.finally(() => {
      if (this.#jobs.get(ip) === job) this.#jobs.delete(ip);
      this.#prune(ip);
    });
  }

  #prune(ip) {
    if (![...this.#keys.values()].some((k) => k.ip === ip)) {
      this.#sessions.delete(ip);
      this.#blocked.delete(ip);
    }
  }

  #display(key, state, message = '') {
    if (this.#keys.get(key.action.id) !== key) return;
    if (key.state !== state) key.action.setImage('imgs/' + state + '.svg');
    key.state = state;
    key.message = message;
    this.#notify(key.action, { type: 'status', state, message });
  }

  #broadcast(ip, info, client) {
    this.#blocked.delete(ip);
    for (const key of this.#keys.values()) {
      if (key.ip !== ip) continue;
      if (key.fingerprint !== info.fingerprint) {
        this.#display(key, 'offline', messages.mismatch);
      } else {
        const label = [info.model, client.protocol, info.on ? 'En marche' : 'À l’arrêt'].join(' · ');
        this.#display(key, info.on ? 'on' : 'off', label);
      }
    }
  }

  status(id) {
    const key = this.#keys.get(id);
    return { state: key?.state || 'setup', message: key?.message || '' };
  }

  async appear(action, settings = {}) {
    const { ip, mode, fingerprint } = settings;
    this.remove(action.id);
    const key = { action };
    this.#keys.set(action.id, key);
    if (!isLocal(ip) || !['toggle', 'on', 'off'].includes(mode) || !/^[0-9a-f]{64}$/.test(fingerprint)) {
      this.#display(key, 'setup');
      return;
    }
    Object.assign(key, { ip, mode, fingerprint });
    if (!this.#account.value) {
      this.#display(key, 'setup', messages.account);
      return;
    }
    this.#display(key, 'busy');
    await this.#refresh(ip);
  }

  remove(id) {
    const old = this.#keys.get(id);
    this.#keys.delete(id);
    if (old?.ip) this.#prune(old.ip);
  }

  async #run(ip, pressed) {
    const account = this.#account.value;
    if (!account || (pressed && this.#keys.get(pressed.action.id) !== pressed)) return;
    const client = this.#sessions.get(ip) || this.#client({ ip, ...account });
    this.#sessions.set(ip, client);
    try {
      let info = infoFor(await client.getInfo());
      if (account !== this.#account.value) return;
      if (pressed && this.#keys.get(pressed.action.id) === pressed) {
        if (pressed.fingerprint !== info.fingerprint) {
          this.#broadcast(ip, info, client);
          pressed.action.showAlert();
          return;
        }
        const target = pressed.mode === 'toggle' ? !info.on : pressed.mode === 'on';
        if (info.on !== target) {
          await client.setPower(target);
          info = infoFor(await client.getInfo(), pressed.fingerprint);
          if (info.on !== target) {
            await sleep(350);
            info = infoFor(await client.getInfo(), pressed.fingerprint);
            if (info.on !== target) throw new TapoError('uncertain');
          }
        }
      }
      if (account === this.#account.value) this.#broadcast(ip, info, client);
    } catch (error) {
      if (account !== this.#account.value) return;
      this.#sessions.delete(ip);
      if (['auth', 'integrity', 'unsupported'].includes(error.kind)) this.#blocked.add(ip);
      for (const key of this.#keys.values()) {
        if (key.ip === ip) this.#display(key, 'offline', explain(error));
      }
      if (pressed) pressed.action.showAlert();
    }
  }

  #refresh(ip) {
    if (this.#jobs.has(ip)) return this.#jobs.get(ip);
    return this.#queue(ip, () => this.#run(ip));
  }

  async poll() {
    if (!this.#account.value || this.#editing) return;
    const ips = new Set([...this.#keys.values()].map((k) => k.ip).filter(Boolean));
    await Promise.all(
      [...ips].filter((ip) => !this.#blocked.has(ip) && !this.#jobs.has(ip)).map((ip) => this.#refresh(ip)),
    );
  }

  async press(action) {
    const key = this.#keys.get(action.id);
    if (!this.#account.value || !key?.ip || this.#editing || key.pressing) {
      await action.showAlert();
      return;
    }
    key.pressing = true;
    this.#display(key, 'busy');
    try {
      await this.#queue(key.ip, () => this.#run(key.ip, key));
    } finally {
      key.pressing = false;
    }
  }

  async configure(action, data, open) {
    if (this.#editing) return { type: 'error', message: messages.busy };
    this.#editing = true;
    try {
      if (data.type === 'forget') {
        await this.#account.forget();
        this.#sessions.clear();
        this.#blocked.clear();
        for (const key of this.#keys.values()) this.#display(key, 'setup');
        return { type: 'forgot', ...this.#account.status };
      }
      const { ip, mode } = data;
      check(ip, mode);
      const existing = this.#account.value;
      const account = existing || open(data.sealed);
      return await this.#queue(ip, async () => {
        const client = this.#sessions.get(ip) || this.#client({ ip, ...account });
        const info = infoFor(await client.getInfo());
        const key = this.#keys.get(action.id);
        if (key?.action !== action) throw new TapoError('busy');
        if (!existing) await this.#account.use(account, data.remember === true);
        const settings = { ip, mode, fingerprint: info.fingerprint };
        await action.setSettings(settings);
        const previous = key.ip;
        Object.assign(key, settings);
        if (previous && previous !== ip) this.#prune(previous);
        this.#sessions.set(ip, client);
        this.#broadcast(ip, info, client);
        return { type: 'saved', ...this.#account.status, ...this.status(action.id) };
      });
    } catch (error) {
      return { type: 'error', message: explain(error) };
    } finally {
      this.#editing = false;
    }
  }
}
