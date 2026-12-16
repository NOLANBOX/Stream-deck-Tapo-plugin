import streamDeck from '@elgato/streamdeck';
import { Account, makeEnvelope } from './account.js';
import { Controller } from './controller.js';

const account = new Account();
const ready = account.load();
const envelope = makeEnvelope();
const notify = (action, data) => {
  if (streamDeck.ui.action?.id === action.id) return streamDeck.ui.sendToPropertyInspector(data);
};
const controller = new Controller(account, notify);
const show = async ({ action, payload }) => {
  await ready;
  if (streamDeck.actions.getActionById(action.id) === action) {
    await controller.appear(action, payload.settings);
  }
};

streamDeck.actions.onWillAppear(show);
streamDeck.settings.onDidReceiveSettings(show);
streamDeck.actions.onWillDisappear(({ action }) => controller.remove(action.id));
streamDeck.actions.onKeyDown(async ({ action }) => {
  await ready;
  await controller.press(action);
});

async function init(action) {
  await ready;
  const { publicKey } = await envelope;
  await notify(action, { type: 'init', publicKey, ...account.status, ...controller.status(action.id) });
}
streamDeck.ui.onDidAppear(({ action }) => init(action));
streamDeck.ui.onSendToPlugin(async ({ action, payload }) => {
  if (payload?.type === 'hello') return init(action);
  if (!['save', 'forget'].includes(payload?.type) || streamDeck.ui.action?.id !== action.id) return;
  await ready;
  const { open } = await envelope;
  const result = await controller.configure(action, payload, open);
  await notify(action, result);
});
setInterval(() => controller.poll(), 10000).unref();
streamDeck.connect();
