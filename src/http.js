import http from 'node:http';

export class TapoError extends Error {
  constructor(kind) {
    super(kind);
    this.kind = kind;
  }
}

// Portée locale validée en amont. Pas de redirection, ni de proxy implicite.
// Un délai absolu s'applique également aux réponses partielles.
export function post(ip, port, path, body, { json = false, cookie, timeout = 4000 } = {}) {
  const data = json ? Buffer.from(JSON.stringify(body)) : body;
  const headers = {
    'Content-Type': json ? 'application/json' : 'application/octet-stream',
    'Content-Length': data.length,
  };
  if (cookie) headers.Cookie = cookie;
  return new Promise((resolve, reject) => {
    const fail = () => reject(new TapoError('network'));
    const req = http.request(
      {
        host: ip,
        port,
        path,
        method: 'POST',
        headers,
        agent: false,
        signal: AbortSignal.timeout(timeout),
      },
      (res) => {
        const parts = [];
        let size = 0;
        res.on('error', fail);
        res.on('data', (chunk) => {
          size += chunk.length;
          if (size > 128 * 1024) {
            reject(new TapoError('unsupported'));
            res.destroy();
            return;
          }
          parts.push(chunk);
        });
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            buf: Buffer.concat(parts),
          }),
        );
      },
    );
    req.on('error', fail);
    req.end(data);
  });
}
