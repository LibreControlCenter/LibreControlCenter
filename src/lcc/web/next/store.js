// What the controller says, kept in one place, and every way to change it.
import htm from "htm";
import { Component, h, render } from "preact";
import { useEffect, useMemo, useRef as ref, useState as state } from "preact/hooks";
import { dec, fixed, tr, wrong } from "./lang.js";
import { clone, onAir, tunnels } from "./net.js";

const make = htm.bind(h);
/** @type {(parts: any, ...values: any[]) => any} */
export const html = (parts, ...values) => make(fixed(parts), ...values);

// What a page holds on to is of any kind, and nothing at first.
export const useState = /** @type {(first?: any) => [any, (next: any) => void]} */ (state);
export const useRef = /** @type {(first?: any) => { current: any }} */ (ref);

export { Component, render, useEffect, useMemo };

const BASE = new URL("../api/", new URL(".", location.href));

// --- API ---------------------------------------------------------------------------

// A server on the LAN wants a token; it comes once in the link (#t=…).
// Whoever is in already stays who they are, as long as that is good: a link from
// somebody else must not make them work under another name without noticing.
const given = location.hash.match(/^#t=([^/]+)/);
/** @type {string | null} */
let spare = null;

if (given) {
  const t = decodeURIComponent(given[1]);
  if (localStorage.getItem("lcc.token")) spare = t;
  else localStorage.setItem("lcc.token", t);
  history.replaceState(null, "", location.pathname + location.search);
}

export const setToken = (t) => localStorage.setItem("lcc.token", t.trim());

const words = (d) => {
  const msg = wrong(d.msg.replace(/^Value error, /, ""));
  const where = (d.loc || []).filter((x) => typeof x === "string" && x !== "body").pop();
  return /^Value error/.test(d.msg) || !where ? msg : `${where}: ${msg}`;
};

// Which state of the site this page shows. It goes along with every change, so
// that what somebody else changed in the meantime is not overwritten.
let seen = null;

// The controller was updated while this page was open: the next page somebody
// goes to is loaded anew. Not before, there may be something half typed.
let version = null,
  outdated = false;

addEventListener("hashchange", (e) => {
  const page = (url) => url.split("#")[1]?.split("?")[0];
  if (outdated && page(e.oldURL) !== page(e.newURL)) location.reload();
});

export async function api(method, path, body) {
  const token = localStorage.getItem("lcc.token");
  /** @type {any} */
  const headers = {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(seen && method !== "GET" ? { "LCC-Seen": seen } : {}),
    ...(body === undefined ? {} : { "Content-Type": "application/json" }),
  };
  let r;
  try {
    r = await fetch(new URL(path, BASE), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error(tr("The controller does not answer. Nothing was saved."));
  }
  const page = r.headers.get("LCC-Page");
  outdated ||= !!(page && version && page !== version);
  version ||= page;
  const data = await r.json().catch(() => null);
  // Without an answer of ours it was Home Assistant that refused: its session ends with a restart.
  // And a wrong password somewhere on the page is no reason to close all of it.
  if (r.status === 401 && data && "accounts" in data && spare) {
    setToken(spare);
    spare = null;
    return api(method, path, body);
  }
  if (r.status === 401 && (!data || "accounts" in data))
    set({ locked: !data ? "session" : data.accounts ? "account" : "token" });
  if (!r.ok) {
    const d = data && data.detail;
    throw Object.assign(
      new Error(Array.isArray(d) ? d.map(words).join("\n") : d ? wrong(String(d)) : `HTTP ${r.status}`),
      {
        status: r.status,
      },
    );
  }
  if (r.headers.has("LCC-Commit")) seen = r.headers.get("LCC-Commit");
  return data;
}

// --- store -------------------------------------------------------------------------

const listeners = new Set();

/** What there is of a site is there before any page is drawn.
 * @type {{ sites: any[], site: any, doc: any, pending: any, status: any, live: any, schema: any, secrets: any[], toast: any, locked: any, me: any, job: any, [more: string]: any }} */
export const store = {
  sites: [],
  site: null,
  doc: null,
  pending: null,
  status: null,
  live: null,
  schema: null,
  secrets: [],
  toast: null,
  read: 0, // how often everything was read again
  locked: false,
  me: null,
  job: null,
};

// Who is signed in, and what they may do.
export const me = () => store.me || { rights: {} };
const ROLES = ["look", "everyday", "everything"];
// Whether it may do that here, so that nothing is asked for only to be refused.
export const may = (role) => {
  const r = me().rights;
  return ROLES.indexOf(r[store.site] || r["*"]) >= ROLES.indexOf(role);
};

let changes = 0;
export function set(patch) {
  Object.assign(store, patch);
  changes++;
  listeners.forEach((f) => f());
}

/** The list of sites with the name this one has now. */
const named = (id, doc) => store.sites.map((x) => (x.id === id ? { ...x, name: doc.title || doc.name } : x));

export function useStore() {
  const [, tick] = useState(0),
    drawn = changes;
  useEffect(() => {
    const f = () => tick((n) => n + 1);
    listeners.add(f);
    // What came between the drawing and now was told to nobody here.
    if (changes !== drawn) f();
    return () => listeners.delete(f);
  }, []);
  return store;
}

export async function loadSite(id) {
  const [doc, pending, status, live, secrets, firmware] = await Promise.all([
    ...["", "/pending", "/status"].map((p) => api("GET", `sites/${id}${p}`)),
    api("GET", `sites/${id}/live`).catch(() => null),
    api("GET", `sites/${id}/secrets`).catch(() => []),
    api("GET", `sites/${id}/firmware`).catch(() => null),
  ]);
  localStorage.setItem("lcc.site", id);
  set({
    site: id,
    doc,
    sites: named(id, doc),
    pending,
    status,
    live: live && live.enabled ? live : null,
    secrets,
    firmware,
    ...(store.site === id ? {} : { job: null }),
  });
  const going = status.jobs.find((j) => j.state === "running" && (j.kind === "apply" || j.kind === "plan"));
  if (going && !(store.job && store.job.state === "running")) follow(going).catch(() => {}); // somebody else's, or from before a reload
}

// Something of this site read for one picture: [what came, what went wrong].
// Keeps what it has while it asks again. No path, no question.
export function useApi(path, deps = []) {
  const [got, setGot] = useState([null, null]);
  useEffect(() => {
    if (!path) return;
    let on = true;
    api("GET", `sites/${store.site}/${path}`).then(
      (x) => on && setGot([x, null]),
      (e) => on && setGot(([x]) => [x, e.message]),
    );
    return () => {
      on = false;
    };
  }, [store.site, path, store.read, ...deps]);
  return got;
}

export async function reload() {
  const id = store.site;
  const [doc, pending] = await Promise.all([api("GET", `sites/${id}`), api("GET", `sites/${id}/pending`)]);
  set({ doc, sites: named(id, doc), pending, ...(store.job && store.job.state !== "running" ? { job: null } : {}) }); // what was checked or sent before says nothing about this
}

export async function refreshLive() {
  if (!store.site || document.hidden) return;
  try {
    const live = await api("GET", `sites/${store.site}/live`);
    set({ live: live.enabled ? live : null });
  } catch {
    /* the next round tries again */
  }
}

// Switches a Wi-Fi on the devices and waits until they send it, or no longer do.
export async function switchWifi(w, on) {
  const { failed } = await api("POST", `sites/${store.site}/wlans/${w.id}/switch`, { on });
  const bad = Object.entries(failed);
  if (bad.length) throw new Error(bad.map(([d, e]) => `${d}: ${e}`).join("\n"));
  // The controller itself may be on that router's Wi-Fi: a question without an answer is asked again.
  for (let n = 0; n < 15; n++) {
    const live = await api("GET", `sites/${store.site}/live?now=1`).catch(() => null);
    if (live && live.enabled) set({ live });
    if (live && (!live.enabled || onAir(live, w) === on)) return toast(tr`${w.ssid} is ${on ? tr("on") : tr("off")}`);
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(
    tr`${w.ssid} is still ${on ? tr("off") : tr("on")}. The devices took the switch, but do not show it.`,
  );
}

// Everything on the page anew: the controller asks the devices now and does not
// wait for its next round. What somebody is typing stays.
export async function readAgain() {
  const id = store.site;
  await api("GET", `sites/${id}/live?now=1`);
  if (store.site !== id) return;
  await queued(() => loadSite(id));
  set({ read: store.read + 1 });
}

// Reads the site and the devices again after something was done on the spot.
export const again = () => Promise.all([queued(reload), refreshLive()]);

// Saves go one after the other, each on top of what the last one left. If
// somebody else was faster, the page shows what it is now.
let queue = Promise.resolve();

const queued = (work) => {
  const run = queue.then(work).catch(async (e) => {
    if (e.status === 409) await reload().catch(() => {});
    throw e;
  });
  queue = run.catch(() => {});
  return run;
};

// `make` gets a copy of the site and returns the operations.
export const save = (make, message) =>
  queued(async () => {
    const ops = typeof make === "function" ? make(clone(store.doc)) : make;
    if (!ops.length) return;
    await api("POST", `sites/${store.site}/changes`, { ops, message });
    await reload();
  });

// `hashed`: a login on the devices, of which only the hash is kept.
export const saveSecret = (name, value, hashed) =>
  queued(async () => {
    await api("PUT", `sites/${store.site}/secrets/${name}`, hashed ? { value, hashed } : { value });
    set({ secrets: await api("GET", `sites/${store.site}/secrets`) });
    await reload();
  });

export const discard = (objects) =>
  queued(async () => {
    await api("POST", `sites/${store.site}/discard`, objects ? { objects } : {});
    await reload();
  });

const KEY = {
  networks: "name",
  clients: "name",
  groups: "name",
  devices: "name",
  wlans: "id",
  rules: "id",
  redirects: "id",
};

export const items = (coll, d = store.doc) =>
  (coll === "wlans"
    ? (d.wifi || {}).wlans
    : coll === "rules" || coll === "redirects"
      ? (d.firewall || {})[coll]
      : d[coll]) || [];

export const kindOf = (d) => ({ gateway: tr("Router"), ap: tr("Access point"), switch: tr("Switch") })[d.role];
export const gateway = () => store.doc.devices.find((d) => d.role === "gateway");
export const item = (coll, key, d) => items(coll, d).find((i) => i[KEY[coll]] === key);

// Everything a rule can name as a side: the networks, the VPN and the other sites if there are any.
export const places = (d = store.doc) => [...items("networks", d), ...tunnels(d).map((v) => ({ ...v, vpn: true }))];

// Asks a device to do something now. Answers with what it said.
export const act = async (device, action, args = {}) =>
  (await api("POST", `sites/${store.site}/devices/${encodeURIComponent(device)}/do/${action}`, args)).output;

export const bytes = (n) =>
  n >= 2 ** 40
    ? `${dec(n / 2 ** 40)} TB`
    : n >= 2 ** 30
      ? `${dec(n / 2 ** 30)} GB`
      : n >= 2 ** 20
        ? `${Math.round(n / 2 ** 20)} MB`
        : `${Math.round(n / 1024)} KB`;

// Sets a.b.c, making what is missing on the way; undefined takes the key out.
export function put(obj, path, value) {
  const keys = path.split(".");
  let o = obj;
  for (const k of keys.slice(0, -1)) o = o[k] && typeof o[k] === "object" ? o[k] : (o[k] = {});
  if (value === undefined) delete o[keys.at(-1)];
  else o[keys.at(-1)] = value;
  return obj;
}

export const get = (obj, path) =>
  path.split(".").reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), obj);

const WHAT = {
  networks: "network",
  clients: "client",
  groups: "group",
  devices: "device",
  wlans: "Wi-Fi",
  rules: "rule",
  redirects: "port forward",
};

// Change fields of one item: {"dhcp.start": 100, hidden: undefined}
export const edit = (collection, key, patch) =>
  save(
    (doc) => {
      const value = item(collection, key, doc);
      for (const [p, v] of Object.entries(patch)) put(value, p, v);
      return [{ op: "put", collection, key, value }];
    },
    `Change ${WHAT[collection]} ${key}: ${Object.keys(patch).join(", ")}`,
  );

export const editSection = (path, value) =>
  save((doc) => {
    put(doc, path, value);
    const section = path.split(".")[0];
    return [{ op: "section", section, value: doc[section] ?? null }]; // what is not there would not be sent at all
  }, `Change ${path}`);

// What the engine takes when the site says nothing, from its own schema.
export function dflt(def, field) {
  const d = store.schema && store.schema.site.$defs[def];
  return d && d.properties[field] ? d.properties[field].default : undefined;
}

let toastTimer;

export function toast(text) {
  set({ toast: text });
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => set({ toast: null }), 3200);
}

export async function waitJob(job, onUpdate) {
  for (;;) {
    const j = await api("GET", `jobs/${job.id}?log=true`);
    onUpdate && onUpdate(j);
    if (j.state !== "running") return j;
    await new Promise((r) => setTimeout(r, 900));
  }
}

// "plan" asks the devices what would change, "apply" sends it. The job is in the
// store, so the bar and the page of the changes show the same one.
async function follow(job) {
  const site = store.site;
  try {
    const j = await waitJob(
      job,
      (x) =>
        store.site === site && set({ job: x.state === "ok" && x.kind === "apply" ? { ...x, state: "running" } : x }),
    );
    if (store.site !== site) return;
    if (j.state === "ok" && j.kind === "apply") {
      await loadSite(site);
      set({ job: j });
      toast(tr("Applied"));
    } // until then the old changes still stand there
  } catch (/** @type {any} */ e) {
    if (store.site === site) set({ job: { ...job, state: "failed", error: e.message } });
  }
}

export async function runJob(kind, body = {}) {
  if (store.job && store.job.state === "running") return;
  set({ job: { kind, state: "running", started: Date.now() / 1000 } });
  try {
    await follow(await api("POST", `sites/${store.site}/${kind}`, body));
  } catch (/** @type {any} */ e) {
    set({ job: { kind, state: "failed", error: e.message } });
  }
}
