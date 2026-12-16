'use strict';

const $ = (id) => document.getElementById(id);
let socket, context, action, account, sending, timer, dirty;

function send(payload) {
  if (socket.readyState !== WebSocket.OPEN) throw new Error();
  socket.send(JSON.stringify({ event: 'sendToPlugin', action, context, payload }));
}

function result(message = '', error = false) {
  $('result').hidden = !message;
  $('result').textContent = message;
  $('result').classList.toggle('error', error);
}

function busy(value) {
  sending = value;
  $('fields').disabled = !!value || !account;
  $('submit').textContent = value === 'save' ? 'Lecture de l’état…' : 'Tester et enregistrer';
  clearTimeout(timer);
  if (value)
    timer = setTimeout(() => {
      busy(null);
      result('Aucune réponse du plugin. Vérifiez la connexion puis réessayez.', true);
    }, 35000);
}

function updateNote() {
  $('storage').textContent = !account.canStore
    ? 'Coffre indisponible. Le compte sera oublié à la fermeture du plugin.'
    : $('remember').checked
      ? 'Un seul compte pour toutes les touches.'
      : 'Le compte sera oublié à la fermeture du plugin.';
}

function showAccount(data) {
  account = { ...account, ...data };
  $('pass').value = '';
  $('user').value = '';
  $('credentials').hidden = data.hasAccount;
  $('user').disabled = $('pass').disabled = data.hasAccount;
  $('remember').disabled = !data.canStore;
  $('remember').checked = data.canStore;
  $('account').hidden = !data.hasAccount;
  $('confirm').hidden = true;
  $('account-label').textContent = data.stored
    ? 'Compte TP-Link mémorisé'
    : 'Compte actif pour cette session';
  updateNote();
}

function status(data) {
  $('status').dataset.state = data.state;
  $('status').textContent =
    data.message || (data.state === 'busy' ? 'Lecture de l’état…' : 'Configurer cette touche');
}

function receive(data) {
  switch (data.type) {
    case 'init':
      if (!account) {
        showAccount(data);
        busy(null);
      }
      if (!dirty) status(data);
      break;
    case 'status':
      if (!dirty && !sending) status(data);
      break;
    case 'forgot':
    case 'saved':
      busy(null);
      dirty = false;
      showAccount(data);
      status(data);
      result(data.type === 'saved' ? 'Touche enregistrée.' : 'Compte déconnecté de toutes les touches.');
      break;
    case 'error':
      busy(null);
      result(data.message, true);
      break;
  }
}

// Point d'entrée imposé par Stream Deck. L'UUID de l'inspecteur sert de contexte.
window.connectElgatoStreamDeckSocket = (port, uuid, event, info, rawAction) => {
  const instance = JSON.parse(rawAction);
  context = uuid;
  action = instance.action;
  const settings = instance.payload.settings || {};
  $('ip').value = settings.ip || '';
  if (['on', 'off', 'toggle'].includes(settings.mode)) $('form').elements.mode.value = settings.mode;
  socket = new WebSocket('ws://127.0.0.1:' + Number(port));
  socket.onopen = () => {
    socket.send(JSON.stringify({ event, uuid }));
    send({ type: 'hello' });
  };
  socket.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (message.event === 'sendToPropertyInspector') receive(message.payload);
  };
  socket.onclose = () => {
    clearTimeout(timer);
    $('fields').disabled = true;
    $('pass').value = '';
    $('status').textContent = 'Stream Deck déconnecté';
  };
};

$('form').addEventListener('input', () => {
  dirty = true;
  result();
  $('status').textContent = 'Réglages à enregistrer';
  $('status').dataset.state = 'setup';
});
$('remember').addEventListener('change', updateNote);
$('forget').onclick = () => {
  $('confirm').hidden = false;
};
$('cancel').onclick = () => {
  $('confirm').hidden = true;
};
$('remove').onclick = () => {
  busy('forget');
  send({ type: 'forget' });
};

$('form').onsubmit = async (event) => {
  event.preventDefault();
  if (sending || !account) return;
  busy('save');
  result();
  const data = { type: 'save', ip: $('ip').value.trim(), mode: $('form').elements.mode.value };
  try {
    if (!account.hasAccount) {
      const input = new TextEncoder().encode(
        JSON.stringify({ user: $('user').value.trim(), pass: $('pass').value }),
      );
      if (input.length > 318) {
        busy(null);
        return result('L’e-mail et le mot de passe dépassent la longueur acceptée.', true);
      }
      const key = await crypto.subtle.importKey(
        'jwk',
        account.publicKey,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt'],
      );
      const cipher = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, input);
      input.fill(0);
      data.sealed = btoa(String.fromCharCode(...new Uint8Array(cipher)));
      data.remember = $('remember').checked;
    }
    send(data);
  } catch {
    busy(null);
    result('Envoi sécurisé impossible. Fermez puis rouvrez la configuration de la touche.', true);
  }
};
