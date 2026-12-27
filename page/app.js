import { useTabs } from "/tabs.js";

const BOTS = { telegram: "t.me", max: "max.ru" };
const SITE = "pass.joyspace.app";
const API = "https://pass-api.joyspace.app/v1/";
const REFRESH = 2000;
const COMMAND = "sudo joypass";
const PAUSE = 1000;
const RESULT_CHECKS = 20;
const LINK_LIFETIME = 600000;
const ALGORITHMS = [-49, -48, -7];
const NAME = /^[!-~](?:[ -~]{0,62}[!-~])?$/;
const ALERTS = "Alerts are off. Connect them once to get every sign-in on your phone.";
const LINK_GONE = {
  title: "This link no longer works",
  text: "It has expired or was already used.",
};

const byId = (id) => document.getElementById(id);
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let core;
let session = null;
let own = null;
let screen = 0;
let renaming = Promise.resolve();

function hasUsedPasskey() {
  try {
    return localStorage.getItem("passkey") === "used";
  } catch {
    return false;
  }
}

function rememberPasskey() {
  try {
    localStorage.setItem("passkey", "used");
  } catch {
    return;
  }
}

function browserLink() {
  const address = `${location.host}/?browser${location.hash}`;
  if (/Android/.test(navigator.userAgent)) {
    return `intent://${address}#Intent;scheme=https;end`;
  }
  const isApple = /iPhone|iPad|iPod/.test(navigator.userAgent)
    || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
  return isApple ? `x-safari-https://${address}` : null;
}

function isInsideApp() {
  if (location.search === "?browser" || !browserLink()) {
    return false;
  }
  const isBrowser = /CriOS|FxiOS|EdgiOS|OPiOS|OPT\/|DuckDuckGo|YaBrowser|Brave/.test(navigator.userAgent);
  return !window.PublicKeyCredential || (Boolean(window.webkit?.messageHandlers) && !isBrowser);
}

function leaveApp() {
  const open = async () => {
    location.href = browserLink();
    leave();
  };
  const leave = () => show({
    title: "Continue in your browser",
    text: "Passkeys do not work inside this app.",
    actions: [["Open browser", open], ...(window.PublicKeyCredential ? [["Stay here", stay]] : [])],
  });
  const stay = () => start(true);
  leave();
  location.href = browserLink();
}

async function loadCore() {
  if (core) {
    return;
  }
  const response = await fetch("/joypass.wasm");
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), {});
  core = instance.exports;
}

function ask(call, values) {
  const input = encoder.encode(JSON.stringify({ call, ...values }));
  const start = core.reserve(input.length);
  new Uint8Array(core.memory.buffer, start, input.length).set(input);
  const output = core.call(start, input.length);
  const length = new DataView(core.memory.buffer).getUint32(output, true);
  const text = decoder.decode(new Uint8Array(core.memory.buffer, output + 4, length));
  core.release(output, length);
  const answer = JSON.parse(text);
  if ("error" in answer) {
    throw new Error("JoyPass could not verify the data it received. Nothing was approved.");
  }
  return answer.ok;
}

function toText(buffer) {
  const bytes = new Uint8Array(buffer);
  const plain = Array.from(bytes, (byte) => String.fromCharCode(byte)).join("");
  return btoa(plain).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function toBytes(text) {
  const plain = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(plain, (char) => char.charCodeAt(0));
}

async function request(method, path, body) {
  const headers = {};
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (session) {
    headers.Authorization = `Bearer ${session}`;
  }
  const options = {
    method,
    headers,
    cache: "no-store",
    credentials: "omit",
    body: body === undefined ? undefined : JSON.stringify(body),
  };
  const response = await fetch(API + path, options).catch(async (error) => {
    if (method !== "GET") {
      throw error;
    }
    await new Promise((done) => setTimeout(done, PAUSE));
    return fetch(API + path, options);
  });
  if (response.status === 404) {
    return null;
  }
  if (response.status === 403 && session) {
    session = null;
    throw new Error("Your time on this page ran out. Open it again.");
  }
  if (response.status === 429) {
    throw new Error("Too many attempts. Try again later.");
  }
  if (!response.ok) {
    throw new Error("JoyPass is not available right now. Try again.");
  }
  return response.status === 204 ? true : response.json();
}

function mark(text, isChecked) {
  const badge = document.createElement("span");
  badge.className = isChecked ? "own" : "own plain";
  badge.textContent = text;
  return badge;
}

function ownMark() {
  return mark("Your IP", true);
}

function shortAddress(address, size) {
  const parts = address.split(":");
  return parts.length > size ? `${parts.slice(0, size).join(":")}:...` : address;
}

function fillRow(button, { title, text, label, badge }) {
  const name = document.createElement("strong");
  const detail = document.createElement("span");
  name.textContent = title;
  detail.textContent = text;
  button.className = "row";
  button.setAttribute("aria-label", label);
  button.replaceChildren(name, detail, ...(badge ? [mark(badge, true)] : []));
}

function signInRow({ server, user, source, isOwn }) {
  return {
    title: `${user}@${server}`,
    text: `from ${shortAddress(source, isOwn ? 2 : 4)}`,
    label: `${user} on ${server}, from ${source}${isOwn ? ", your IP" : ""}`,
    badge: isOwn ? "Your IP" : "",
  };
}

function copyable(value, title, term) {
  const place = document.createElement("span");
  place.className = "copyable";
  place.textContent = value;
  place.title = title;
  const label = term ?? place;
  const name = label.textContent;
  place.addEventListener("click", async () => {
    if (!getSelection().isCollapsed) {
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      label.textContent = "Copied";
      setTimeout(() => (label.textContent = name), 1500);
    } catch {
      getSelection().selectAllChildren(place);
    }
  });
  return place;
}

function withCommand(text) {
  return text.split(COMMAND).flatMap((part, index) => (index === 0 ? [part] : [copyable(COMMAND, "Copy"), part]));
}

function show({ title, text = "", steps = [], facts = [], warning = "", note = "", actions = [], view = "task" }) {
  screen += 1;
  delete document.documentElement.dataset.link;
  byId("bell").hidden ||= !session;
  byId("passkeys").hidden ||= !session;
  document.body.dataset.view = view;
  byId("title").textContent = title;
  byId("text").replaceChildren(...withCommand(text));
  byId("text").hidden = !text;
  byId("steps").hidden = steps.length === 0;
  byId("steps").replaceChildren(
    ...steps.map((step) => {
      const line = document.createElement("li");
      line.append(...withCommand(step));
      return line;
    }),
  );
  byId("warning-text").textContent = warning;
  byId("warning").hidden = !warning;
  byId("note").textContent = note;
  byId("note").hidden = !note;
  byId("problem").hidden = true;
  byId("facts").hidden = facts.length === 0;
  byId("facts").replaceChildren(
    ...facts.flatMap(([name, value, isOwn]) => {
      const term = document.createElement("dt");
      const detail = document.createElement("dd");
      term.textContent = name;
      detail.append(name === "From" ? copyable(value, "Copy IP", term) : value);
      if (isOwn) {
        detail.append(" ", ownMark());
      }
      return [term, detail];
    }),
  );
  const buttons = actions.map(([label, action, isQuiet], index) => {
    const button = document.createElement("button");
    if (typeof label === "string") {
      button.textContent = label;
      button.className = index === 0 && !isQuiet ? "main" : "";
    } else {
      fillRow(button, label);
    }
    button.addEventListener("click", () => perform(action));
    return button;
  });
  byId("actions").replaceChildren(...buttons);
  byId("title").focus({ preventScroll: true });
}

async function perform(action) {
  const buttons = [...byId("actions").children];
  buttons.forEach((button) => (button.disabled = true));
  byId("problem").hidden = true;
  const own = screen;
  try {
    await action();
    if (own === screen) {
      buttons.forEach((button) => (button.disabled = false));
    }
  } catch (error) {
    byId("problem").textContent = explain(error);
    byId("problem").hidden = false;
    buttons.forEach((button) => (button.disabled = false));
    if (error.name === "NotAllowedError" && browserLink() && location.search !== "?browser" && !byId("actions").querySelector(".browser")) {
      const button = document.createElement("button");
      button.className = "browser";
      button.textContent = "Open in browser";
      button.addEventListener("click", () => (location.href = browserLink()));
      byId("actions").append(button);
    }
  }
}

function explain(error) {
  if (error.name === "NotAllowedError") {
    return "The passkey was not used. Try again when you are ready.";
  }
  if (error.name === "InvalidStateError") {
    return "This device already has your passkey. Choose another device.";
  }
  if (error instanceof TypeError) {
    return "No connection to JoyPass. Check your internet connection and try again.";
  }
  return error.message;
}

function deviceName(credential) {
  const systems = [["iPhone", "iPhone"], ["iPad", "iPad"], ["Android", "Android"], ["Macintosh", "Mac"], ["Windows", "Windows"], ["Linux", "Linux"]];
  const found = systems.find(([part]) => navigator.userAgent.includes(part));
  const device = credential.authenticatorAttachment === "cross-platform" || !found ? "Another device" : found[1];
  const date = new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
  return `${device}, ${date}`;
}

async function createPasskey(known = []) {
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { id: SITE, name: "JoyPass" },
      user: {
        id: crypto.getRandomValues(new Uint8Array(32)),
        name: "JoyPass",
        displayName: "JoyPass",
      },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: ALGORITHMS.map((alg) => ({ type: "public-key", alg })),
      authenticatorSelection: {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: "required",
      },
      excludeCredentials: known.map((id) => ({ type: "public-key", id: toBytes(id) })),
      attestation: "none",
    },
  });
  const data = credential.response.getAuthenticatorData();
  const flags = new Uint8Array(data)[32];
  return {
    credential: toText(credential.rawId),
    passkey: ask("read_passkey", { data: toText(data) }),
    name: deviceName(credential),
    synced: (flags & 0x10) !== 0,
  };
}

async function usePasskey(challenge, allowed = []) {
  const credential = await navigator.credentials.get({
    publicKey: {
      rpId: SITE,
      challenge: toBytes(challenge),
      userVerification: "required",
      allowCredentials: allowed.map((id) => ({ type: "public-key", id: toBytes(id) })),
    },
  });
  return {
    credential: toText(credential.rawId),
    assertion: {
      authenticator_data: toText(credential.response.authenticatorData),
      client_data_json: toText(credential.response.clientDataJSON),
      signature: toText(credential.response.signature),
    },
  };
}

function passkeyOf(identity, credential) {
  const found = identity.credentials.find((item) => item.credential === credential);
  if (!found) {
    throw new Error("JoyPass does not know this passkey.");
  }
  return found.passkey;
}

function isName(name) {
  return typeof name === "string" && NAME.test(name);
}

function passkeysOf(identity) {
  return ask("list_passkeys", { identity }).map((one, index) => {
    const known = identity.credentials.find((item) => item.passkey === one.passkey);
    return { ...one, credential: known?.credential, name: isName(known?.name) ? known.name : `Passkey ${index + 1}` };
  });
}

function activeOf(identity) {
  const active = passkeysOf(identity).filter((one) => one.is_active);
  const credentials = active.map((one) => one.credential).filter(Boolean);
  return { active, credentials };
}

async function changePasskeys(identity, change, allowed, added = []) {
  const used = await usePasskey(ask("prepare_change", { identity, change }), allowed);
  const signer = passkeyOf(identity, used.credential);
  const signed = { change, signer, assertion: used.assertion };
  const next = { ...ask("apply_change", { identity, signed }), credentials: [...identity.credentials, ...added] };
  const { credentials } = activeOf(next);
  const kept = next.credentials.filter((item) => credentials.includes(item.credential));
  if (!(await request("PUT", `ids/${identity.id}`, { ...next, credentials: kept }))) {
    throw new Error("JoyPass is not available right now. Try again.");
  }
  own.identity = next;
}

async function openIdentity() {
  session = null;
  const { nonce } = await request("POST", "owner/challenge");
  const challenge = ask("owner_challenge", { nonce });
  const used = await usePasskey(challenge);
  const found = await request("POST", "owner/session", { nonce, ...used });
  if (!found) {
    throw new Error("JoyPass does not recognize this passkey. If you already use it, connect to your server from the terminal and try again. If not, create one with sudo joypass.");
  }
  const { identity } = found;
  const passkey = passkeyOf(identity, used.credential);
  ask("check_identity", { identity, passkey, challenge, assertion: used.assertion });
  session = found.session;
  own = { identity, credential: used.credential };
  rememberPasskey();
  return identity;
}

async function setup(secret) {
  session = null;
  const mailbox = ask("mailbox", { secret });
  const server = await request("GET", `setup/${mailbox}`);
  if (!server) {
    show({ ...LINK_GONE, note: "If you did not open it before, cancel the setup in your terminal. Then run sudo joypass again." });
    return;
  }

  const connect = async (identity) => {
    const answer = ask("connect_server", {
      secret,
      id: identity.id,
      passkey: server.takes_passkey ? passkeyOf(identity, own.credential) : null,
    });
    if (!(await request("POST", `setup/${mailbox}`, answer))) {
      show(LINK_GONE);
      return false;
    }
    history.replaceState(null, "", "/");
    return true;
  };

  const connected = async (identity) => {
    const finish = (note) => async () => ready(identity, note);
    await offerAlerts({
      title: "Now turn on alerts",
      text: "Your passkey works. Now get every sign-in on your phone, in the messenger you use.",
      on: finish("Alerts are on. "),
      off: finish("To turn on alerts later, open pass.joyspace.app. "),
    }).catch(finish(""));
  };

  const ready = (identity, note) => {
    show({
      title: "Passkey confirmed",
      text: "Go back to your terminal to finish the setup.",
      facts: [["Server", server.server_name], ["JoyPass ID", identity.id]],
      note: `${note}The terminal must show the same JoyPass ID.`,
    });
  };

  const create = async () => {
    const made = await createPasskey();
    const identity = {
      ...ask("new_identity", { passkey: made.passkey }),
      credentials: [{ credential: made.credential, passkey: made.passkey, name: made.name }],
    };
    session = (await request("PUT", `ids/${identity.id}`, identity)).session;
    own = { identity, credential: made.credential };
    rememberPasskey();
    if (!(await connect(identity))) {
      return;
    }
    if (made.synced) {
      await connected(identity);
    } else {
      addPasskey({
        title: "Add a second passkey",
        text: "This passkey is only on this device. Add a second one now, so you can still sign in if you lose it.",
        note: "Choose another device or a security key.",
        before: ["Finish the setup in your terminal", "Sign in to the server with your first passkey"],
        back: ["Later", () => connected(identity)],
        next: ["Continue", () => connected(identity)],
      });
    }
  };

  const use = async () => {
    const identity = await openIdentity();
    if (await connect(identity)) {
      await connected(identity);
    }
  };

  const choices = [["Create a passkey", create], ["Use my JoyPass passkey", use]];
  show({
    title: `Connect ${server.server_name}`,
    text: "You will sign in to this server with a passkey: your fingerprint, face, or screen lock.",
    actions: hasUsedPasskey() ? choices.reverse() : choices,
  });
}

function alertActions(state) {
  return state.can_connect_alerts && !state.alerts ? [["Turn on alerts", openAlerts]] : [];
}

function showBell(state) {
  byId("bell").hidden = !session || !state.alerts || !state.can_connect_alerts;
}

function isBotLink({ channel, link }) {
  try {
    const { protocol, host } = new URL(link);
    return protocol === "https:" && host === BOTS[channel];
  } catch {
    return false;
  }
}

function channelRow({ channel, name, link }, connected) {
  const isOn = connected.includes(channel);
  const row = document.createElement("a");
  const title = document.createElement("strong");
  const hint = document.createElement("span");
  row.className = "row";
  row.href = link;
  row.target = "_blank";
  row.rel = "noopener noreferrer";
  row.setAttribute("aria-label", isOn ? `Change ${name} chat` : `Connect ${name}`);
  title.textContent = name;
  hint.textContent = isOn ? "Change chat" : "Press Start in the bot";
  row.append(title, hint, mark(isOn ? "On" : "Connect", isOn));
  return row;
}

function alertsWindow() {
  if (!byId("alerts")) {
    document.body.append(byId("alerts-window").content.cloneNode(true));
    const dialog = byId("alerts");
    byId("alerts-close").addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => event.target === dialog && dialog.close());
  }
  return byId("alerts");
}

async function openAlerts() {
  const dialog = alertsWindow();
  let shown;
  const refresh = async () => {
    const state = await request("GET", "owner");
    const links = (await request("POST", "owner/alerts")).links.filter(isBotLink);
    const text = JSON.stringify([state.alerts_channels, links]);
    showBell(state);
    if (text !== shown) {
      byId("channels").replaceChildren(...links.map((one) => channelRow(one, state.alerts_channels)));
      byId("alerts-note").hidden = !state.alerts;
      shown = text;
    }
  };
  const follow = () => setTimeout(async () => {
    if (!dialog.open) {
      return;
    }
    await refresh().catch(() => {});
    if (session) {
      follow();
    } else {
      dialog.close();
    }
  }, REFRESH);
  await refresh();
  if (!dialog.open) {
    dialog.showModal();
    follow();
  }
}

function hasRequests(state) {
  return state.new_servers.length > 0 || state.sign_ins.length > 0;
}

async function offerAlerts({ title, text, on, off, isReady = (state) => state.alerts }) {
  const state = await request("GET", "owner");
  showBell(state);
  if (alertActions(state).length === 0) {
    await on();
    return;
  }
  show({ title, text, actions: [["Choose a messenger", openAlerts], ["Not now", off]] });
  const own = screen;
  const end = Date.now() + LINK_LIFETIME;
  const wait = async () => {
    if (own !== screen || !session) {
      return;
    }
    const now = await request("GET", "owner").catch(() => null);
    if (own !== screen) {
      return;
    }
    if (now && isReady(now)) {
      showBell(now);
      byId("alerts")?.close();
      await on();
    } else if (Date.now() > end) {
      await offerAlerts({ title, text, on, off, isReady });
    } else {
      setTimeout(() => wait().catch(() => {}), REFRESH);
    }
  };
  setTimeout(() => wait().catch(() => {}), REFRESH);
}

async function overview() {
  const state = await request("GET", "owner");
  byId("passkeys").hidden = false;
  const isReady = (one) => one.alerts || hasRequests(one);
  if (isReady(state)) {
    await watch();
    return;
  }
  await offerAlerts({
    title: "Turn on alerts",
    text: "Get every sign-in on your phone, in the messenger you use. Then you do not need to remember this page.",
    on: watch,
    off: watch,
    isReady,
  });
}

function addPasskey({ title, text, note, before, back, next }) {
  const { identity } = own;
  const { credentials } = activeOf(identity);

  const add = async () => {
    const made = await createPasskey(credentials);
    show({
      title: "Confirm the new passkey",
      text: "Use the passkey you already have once more to allow the new one.",
      actions: [["Confirm", () => confirm(made)], ["Skip", back[1]]],
    });
  };

  const confirm = async ({ credential, passkey, name }) => {
    await changePasskeys(identity, { add: passkey }, credentials, [{ credential, passkey, name }]);
    const added = passkeysOf(own.identity).find((one) => one.passkey === passkey);
    show({
      title: "Allow it on each server",
      text: "Each server keeps its own list of passkeys and does not accept this one yet.",
      steps: [
        ...before,
        "Run: sudo joypass",
        "If it shows the same code as below, confirm it",
        "If you use JoyPass on other servers, run the command it prints on each of them",
      ],
      facts: [["Code", added.short], ["Passkey", name]],
      actions: [next],
    });
  };

  show({ title, text, note, actions: [["Add another passkey", add], back] });
}

async function myPasskeys() {
  await renaming;
  const identity = await request("GET", `credentials/${own.credential}`);
  if (identity?.id !== own.identity.id) {
    throw new Error("JoyPass is not available right now. Try again.");
  }
  own.identity = identity;
  const { active } = activeOf(identity);
  const row = (one) => ({
    title: one.name,
    text: `Code ${one.short}`,
    label: `${one.name}, code ${one.short}`,
    badge: one.credential === own.credential ? "In use" : "",
  });
  const add = async () => addPasskey({
    title: "Add a passkey",
    text: "Create it on another device, so you can still sign in if you lose this one.",
    note: "Choose another device or a security key.",
    before: ["Sign in to a server with your old passkey"],
    back: ["Back", myPasskeys],
    next: ["My passkeys", myPasskeys],
  });
  show({
    title: "My passkeys",
    text: "To allow a new passkey, run sudo joypass on your server.",
    actions: [
      ...active.map((one) => [row(one), async () => onePasskey(one, active)]),
      ["Add a passkey", add],
      ["Back", watch],
    ],
  });
}

function pencil() {
  const space = "http://www.w3.org/2000/svg";
  const image = document.createElementNS(space, "svg");
  const path = document.createElementNS(space, "path");
  image.setAttribute("viewBox", "0 0 24 24");
  image.setAttribute("aria-hidden", "true");
  path.setAttribute("d", "M4 20l1-5L16 4l4 4L9 19zM13.5 6.5l4 4");
  image.append(path);
  return image;
}

function editableName(passkey) {
  const opened = screen;
  const title = byId("title");
  const problem = byId("problem");

  const rest = () => {
    const button = document.createElement("button");
    button.className = "name";
    button.title = "Rename";
    button.setAttribute("aria-label", `${passkey.name}, rename`);
    button.append(passkey.name, pencil());
    button.addEventListener("click", edit);
    title.replaceChildren(button);
  };

  const edit = () => {
    const input = document.createElement("input");
    let isBusy = false;
    input.className = "name";
    input.maxLength = 64;
    input.autocomplete = "off";
    input.spellcheck = false;
    input.value = passkey.name;
    input.setAttribute("aria-label", "Passkey name");

    const check = () => {
      const name = input.value.trim();
      const isGood = !name || isName(name);
      problem.textContent = "Use English letters, digits, and symbols.";
      problem.hidden = isGood;
      return isGood;
    };

    const close = (hasFocus) => {
      isBusy = true;
      problem.hidden = true;
      rest();
      if (hasFocus) {
        title.focus({ preventScroll: true });
      }
    };

    const save = async (hasFocus) => {
      const name = input.value.trim();
      if (isBusy || !check()) {
        return;
      }
      if (!name || name === passkey.name) {
        close(hasFocus);
        return;
      }
      isBusy = true;
      input.readOnly = true;
      try {
        if (!(await request("POST", "owner/name", { credential: passkey.credential, name }))) {
          throw new Error("JoyPass is not available right now. Try again.");
        }
        passkey.name = name;
        if (opened === screen) {
          close(hasFocus);
        }
      } catch (error) {
        if (opened === screen) {
          problem.textContent = explain(error);
          problem.hidden = false;
          input.readOnly = false;
          isBusy = false;
        }
      }
    };

    input.addEventListener("input", check);
    input.addEventListener("blur", () => (renaming = isBusy ? renaming : save(false)));
    input.addEventListener("keydown", (event) => {
      if (event.isComposing) {
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        renaming = isBusy ? renaming : save(true);
      } else if (event.key === "Escape" && !isBusy) {
        close(true);
      }
    });
    title.replaceChildren(input);
    input.focus();
    input.select();
  };

  rest();
}

function onePasskey(passkey, active) {
  const others = active.filter((one) => one !== passkey).map((one) => one.credential).filter(Boolean);
  const isUsed = passkey.credential === own.credential;

  const remove = async () => {
    await changePasskeys(own.identity, { remove: passkey.passkey }, others);
    show({
      title: "Passkey removed",
      text: "Each server stops accepting it at your next sign-in there. Sign in to every server once.",
      facts: [["Passkey", passkey.name], ["Code", passkey.short]],
      actions: [["My passkeys", myPasskeys]],
    });
  };

  const askRemoval = async () => show({
    title: "Remove this passkey?",
    text: "Confirm with another passkey. You cannot add this one again.",
    facts: [["Passkey", passkey.name], ["Code", passkey.short]],
    actions: [["Remove", remove, true], ["Keep it", myPasskeys]],
  });

  show({
    title: passkey.name,
    text: isUsed ? "You opened this page with this passkey. To remove it, open the page with another one." : "",
    facts: [["Code", passkey.short]],
    actions: [...(isUsed ? [] : [["Remove", askRemoval, true]]), ["Back", myPasskeys]],
  });
  if (passkey.credential) {
    editableName(passkey);
  }
}

function compareAddresses(source, own) {
  const isV6 = (address) => address.includes(":");
  if (!own || isV6(source) !== isV6(own)) {
    return "unknown";
  }
  const network = (address) => (isV6(address) ? address.split(":").slice(0, 4).join(":") : address);
  return network(source) === network(own) ? "same" : "different";
}

function showRefusal(server, passkey, back) {
  show(passkey.is_active ? {
    title: "This server does not accept this passkey yet",
    text: "Sign in with your old passkey or an SSH key, run sudo joypass, and compare the code.",
    facts: [["Server", server], ["Code", passkey.short]],
    actions: back,
  } : {
    title: "This passkey was removed",
    text: "Use another passkey to sign in.",
    facts: [["Server", server], ["Code", passkey.short]],
    actions: back,
  });
}

async function signIn(id) {
  const back = session ? [["Back to sign-ins", watch]] : [];
  const found = await request("GET", `sign-in/${id}`);
  if (!found) {
    show({ ...LINK_GONE, actions: back });
    return;
  }
  const { message, identities, address } = found;
  const details = ask("read_sign_in", { id, message });
  const facts = [["Server", details.server], ["User", details.user], ["From", details.source]];
  const match = compareAddresses(details.source, address);

  const approve = async () => {
    const allowed = identities.flatMap((identity) => identity.credentials.map((item) => item.credential));
    const used = await usePasskey(details.challenge, allowed);
    const identity = identities.find((one) => one.credentials.some((item) => item.credential === used.credential));
    if (!identity) {
      throw new Error("This passkey cannot sign in to this server.");
    }
    const passkey = passkeyOf(identity, used.credential);
    const answer = ask("approve_sign_in", { message, identity, passkey, assertion: used.assertion });
    if (!(await request("POST", `sign-in/${id}`, answer))) {
      show({ ...LINK_GONE, actions: back });
      return;
    }
    const approved = { title: "Approved", text: "Your terminal opens in a few seconds.", facts };
    show({ ...approved, actions: back });
    let shown = screen;
    const alerts = session ? await request("GET", "owner").then(alertActions).catch(() => []) : [];
    if (alerts.length > 0 && shown === screen) {
      show({ ...approved, note: ALERTS, actions: [...alerts, ...back] });
      shown = screen;
    }
    const refused = passkeysOf(identity).find((one) => one.passkey === passkey);
    for (let count = 0; count < RESULT_CHECKS && shown === screen; count += 1) {
      const result = await request("GET", `sign-in/${id}/result`).catch(() => null);
      if (result?.outcome === "passkey_refused" && shown === screen) {
        showRefusal(details.server, refused, back);
      }
      if (result?.outcome) {
        return;
      }
      await new Promise((done) => setTimeout(done, PAUSE));
    }
  };

  const cancel = async () => {
    await request("POST", `sign-in/${id}`, "cancel");
    show({ title: "Canceled", text: "The connection was closed.", facts, actions: back });
  };

  show({
    title: "Did you just start this sign-in?",
    facts: match === "same" ? [...facts.slice(0, 2), ["From", details.source, true]] : facts,
    warning: match === "different" ? `Yours is ${address}` : "",
    actions: [["Yes, use passkey", approve, true], ["No, cancel", cancel], ...back],
  });
  const [button] = byId("actions").children;
  button.disabled = true;
  setTimeout(() => (button.disabled = false), PAUSE);
}

async function watch() {
  let shown;
  let own = screen;
  let failed = false;
  const refresh = async () => {
    const state = await request("GET", "owner");
    if (own !== screen) {
      return;
    }
    const text = JSON.stringify([state.alerts_channels, state.new_servers, state.sign_ins.map((one) => one.id)]);
    if (text !== shown) {
      showBell(state);
      showSignIns(state, alertActions(state));
      shown = text;
      own = screen;
    } else if (failed) {
      byId("problem").hidden = true;
    }
    failed = false;
  };
  const follow = () => setTimeout(async () => {
    if (own !== screen || !session) {
      return;
    }
    await refresh().catch((error) => {
      if (own === screen) {
        byId("problem").textContent = explain(error);
        byId("problem").hidden = false;
        failed = true;
      }
    });
    follow();
  }, REFRESH);
  await refresh();
  follow();
}

function showSignIns(state, alerts) {
  const decide = (servers, allow) => async () => {
    for (const { name } of servers) {
      await request("POST", `owner/servers/${name}`, { allow });
    }
    await overview();
  };
  const signIns = state.sign_ins.map(({ id, message }) => {
    const { server, user, source } = ask("read_sign_in", { id, message });
    const isOwn = compareAddresses(source, state.address) === "same";
    return [signInRow({ server, user, source, isOwn }), () => signIn(id)];
  });
  const servers = state.new_servers;
  if (servers.length > 0) {
    const names = servers.map((one) => ["Server", one.server_name]);
    show({
      title: servers.length === 1 ? "Allow this new server?" : `Allow ${servers.length} new servers?`,
      text: "It asks to send you sign-in alerts. This does not let anyone sign in.",
      facts: names,
      note: "Allow only what you just set up.",
      actions: [["Allow", decide(servers, true)], ["Block", decide(servers, false)], ...signIns],
    });
    return;
  }
  show({
    title: signIns.length === 0 ? "No sign-ins are waiting" : "Waiting for you",
    text: signIns.length === 0
      ? "Connect to a server from your terminal. The sign-in appears here."
      : "Choose the sign-in you just started.",
    note: alerts.length > 0 && !state.alerts ? ALERTS : "",
    actions: [...signIns, ...alerts],
  });
}

const ways = useTabs(byId("ways"), () => (byId("copy").textContent = "Copy"));

function showInstall(isOpen) {
  const dialog = byId("install");
  if (!isOpen) {
    dialog.close();
  } else if (!dialog.open) {
    ways.open(0);
    dialog.showModal();
  }
}

async function copyInstall() {
  const source = ways.shown();
  try {
    await navigator.clipboard.writeText(source.textContent.trim());
    byId("copy").textContent = "Copied";
  } catch {
    getSelection().selectAllChildren(source);
    byId("copy").textContent = "Select and copy the text";
  }
}

async function start(isStaying = false) {
  if (window.top !== window.self) {
    show({ title: "Open this page directly", text: "JoyPass does not work inside another website." });
    return;
  }
  const link = location.hash.slice(1);
  showInstall(link === "install");
  if (isStaying !== true && link && isInsideApp()) {
    leaveApp();
    return;
  }
  if (!window.PublicKeyCredential) {
    show({
      title: "Open this page in your browser",
      text: "This app cannot use passkeys. Copy the link and open it in Chrome, Safari, Edge, or Firefox.",
    });
    return;
  }
  try {
    if (/^[0-9a-f]{64}$/.test(link)) {
      await loadCore();
      await signIn(link);
    } else if (/^[1-9A-HJ-NP-Za-km-z]{22}$/.test(link)) {
      await loadCore();
      await setup(link);
    } else {
      loadCore().catch(() => {});
      const open = async () => {
        await loadCore();
        await openIdentity();
        await overview();
      };
      show({
        view: "home",
        title: "Open your servers with a passkey",
        text: "No SSH keys to copy, no passwords to remember. Approve just-in-time access from your phone or any of your devices.",
        actions: [
          ["Install on a server", () => (location.hash = "install")],
          ["My JoyPass", open],
        ],
      });
    }
  } catch (error) {
    show({ title: "Something went wrong", text: explain(error), actions: [["Try again", start]] });
  }
}

byId("bell").addEventListener("click", () => openAlerts().catch((error) => {
  byId("problem").textContent = explain(error);
  byId("problem").hidden = false;
}));
byId("passkeys").addEventListener("click", () => perform(myPasskeys));
byId("copy").addEventListener("click", copyInstall);
byId("close").addEventListener("click", () => showInstall(false));
byId("install").addEventListener("click", (event) => event.target === byId("install") && showInstall(false));
byId("install").addEventListener("close", () => {
  if (location.hash === "#install") {
    history.replaceState(null, "", "/");
  }
});
window.addEventListener("hashchange", start);
start();
