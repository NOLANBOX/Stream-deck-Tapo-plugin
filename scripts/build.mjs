import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';

const out = 'com.nolanbox.tapo.sdPlugin/bin';
const cache = 'node_modules/.cache/keyring';
const { packages } = JSON.parse(readFileSync('package-lock.json', 'utf8'));
const targets = ['darwin-arm64', 'darwin-x64', 'win32-arm64-msvc', 'win32-x64-msvc'];
mkdirSync(out, { recursive: true });
mkdirSync(cache, { recursive: true });

// npm ci n'installe que le module natif de la machine de compilation.
// Le plugin doit aussi embarquer les autres architectures, sans lancer leurs scripts.
function keyringPackage(target) {
  const name = '@napi-rs/keyring-' + target;
  const { version, integrity } = packages['node_modules/' + name];
  const file = cache + '/napi-rs-keyring-' + target + '-' + version + '.tgz';
  if (!existsSync(file)) {
    if (!process.env.npm_execpath)
      throw new Error('Lancez npm run build pour télécharger les modules natifs.');
    execFileSync(
      process.execPath,
      [
        process.env.npm_execpath,
        'pack',
        '--ignore-scripts',
        '--silent',
        '--prefer-offline',
        '--pack-destination',
        cache,
        name + '@' + version,
      ],
      { stdio: 'inherit' },
    );
  }
  const input = readFileSync(file);
  if ('sha512-' + createHash('sha512').update(input).digest('base64') !== integrity) {
    throw new Error('Archive invalide, vérifiez le cache : ' + file);
  }
  // Lecture des deux fichiers attendus uniquement. Aucune extraction vers un chemin fourni par l'archive.
  return (filename) =>
    execFileSync('tar', ['-xzOf', '-', 'package/' + filename], { input, maxBuffer: 8 * 1024 ** 2 });
}

function checkBinary(target, binary) {
  const arm = target.includes('arm64');
  const valid = target.startsWith('darwin')
    ? binary.readUInt32LE(0) === 0xfeedfacf && binary.readUInt32LE(4) === (arm ? 0x100000c : 0x1000007)
    : binary.toString('ascii', 0, 2) === 'MZ' &&
      binary.readUInt32LE(binary.readUInt32LE(60)) === 0x4550 &&
      binary.readUInt16LE(binary.readUInt32LE(60) + 4) === (arm ? 0xaa64 : 0x8664);
  if (!valid || !binary.includes('napi_register_module_v1')) {
    throw new Error('Module natif inattendu pour ' + target);
  }
}

const notices = ['@elgato/streamdeck', '@elgato/utils', 'zod', 'ws', '@napi-rs/keyring'].map((name) => {
  const path = 'node_modules/' + name;
  return name + ' ' + packages[path].version + '\n\n' + readFileSync(path + '/LICENSE', 'utf8');
});

for (const target of targets) {
  const extract = keyringPackage(target);
  const filename = 'keyring.' + target + '.node';
  const binary = extract(filename);
  checkBinary(target, binary);
  writeFileSync(out + '/' + filename, binary);
  notices.push(extract('LICENSE.third-party.md').toString('utf8'));
}
writeFileSync(out + '/licenses.txt', notices.join('\n\n'));
writeFileSync(out + '/package.json', '{"type":"commonjs"}\n');

await build({
  entryPoints: ['src/plugin.js'],
  outfile: out + '/plugin.js',
  platform: 'node',
  target: 'node20',
  format: 'cjs',
  bundle: true,
  charset: 'utf8',
  banner: { js: 'const bundleURL = require("node:url").pathToFileURL(__filename).href;' },
  define: {
    'import.meta.url': 'bundleURL',
    'process.env.WS_NO_BUFFER_UTIL': 'true',
    'process.env.WS_NO_UTF_8_VALIDATE': 'true',
  },
  logLevel: 'info',
});
