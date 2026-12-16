import { post, TapoError } from './http.js';
import { Klap } from './klap.js';
import { Tpap } from './tpap.js';

async function discover(ip, port) {
  // Les firmwares KLAP peuvent ignorer l'URL de découverte TPAP.
  try {
    const reply = await post(
      ip,
      port,
      '/',
      {
        method: 'login',
        params: { sub_method: 'discover' },
      },
      { json: true, timeout: 1800 },
    );
    if (reply.status === 200) return JSON.parse(reply.buf)?.result;
  } catch {
    // Une réponse non JSON ou une déconnexion est possible sur cette URL.
  }
}

export class TapoClient {
  #credentials;
  #session;
  #queue = Promise.resolve();

  constructor({ ip, port = 80, user, pass }) {
    this.ip = ip;
    this.port = port;
    this.#credentials = { user, pass };
  }

  get protocol() {
    return this.#session?.name;
  }

  async #connect() {
    const info = await discover(this.ip, this.port);
    const { user, pass } = this.#credentials;
    const transport = info?.tpap_preferred ? Tpap : Klap;
    const session = new transport(this.ip, this.port, user, pass, info);
    await session.login();
    this.#session = session;
  }

  async #execute(method, params) {
    for (let attempt = 0; ; attempt++) {
      try {
        if (!this.#session) await this.#connect();
        const reply = await this.#session.send(method, params);
        if ([-1012, -1301, 9999, 1002, 1003].includes(reply.error_code)) {
          throw new TapoError('session');
        }
        if (reply.error_code !== 0) throw new TapoError('device');
        return reply.result;
      } catch (error) {
        this.#session = undefined;
        // En cas de doute, une écriture n'est jamais rejouée. La prochaine
        // lecture devra d'abord vérifier l'identité de la prise.
        if (attempt || method !== 'get_device_info' || error.kind !== 'session') throw error;
      }
    }
  }

  #request(method, params) {
    const call = this.#queue.then(() => this.#execute(method, params));
    this.#queue = call.catch(() => {});
    return call;
  }

  getInfo() {
    return this.#request('get_device_info');
  }

  setPower(on) {
    if (typeof on !== 'boolean') throw new TapoError('device');
    return this.#request('set_device_info', { device_on: on });
  }
}
