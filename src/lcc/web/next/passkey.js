// Passkeys: the phone or computer signs in with a finger, a face or its PIN.
import { api } from "./base.js";
import { tr } from "./lang.js";

const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const text = (/** @type {ArrayBuffer} */ buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

/** They belong to the name of a page, and only browsers on HTTPS have them. */
export const can = () =>
  Boolean(window.PublicKeyCredential && window.isSecureContext && !/^[\d.]+$|:/.test(location.hostname));

const said = (/** @type {any} */ e) => {
  if (e.name === "NotAllowedError") return new Error(tr("Cancelled, or it took too long."));
  if (e.name === "InvalidStateError") return new Error(tr("This device has a passkey for you already."));
  return e;
};

export async function make(password, label) {
  const ask = await api("POST", "me/passkeys/new", { password });
  /** @type {any} */
  const got = await navigator.credentials
    .create({
      publicKey: {
        challenge: bytes(ask.question),
        rp: { id: location.hostname, name: "LibreControlCenter" },
        user: { id: bytes(ask.user), name: ask.name, displayName: ask.name },
        pubKeyCredParams: ask.kinds.map((alg) => ({ type: "public-key", alg })),
        excludeCredentials: ask.have.map((id) => ({ type: "public-key", id: bytes(id) })),
        authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
        attestation: "none",
        timeout: 240000,
      },
    })
    .catch((e) => Promise.reject(said(e)));
  const key = got.response.getPublicKey();
  if (!key) throw new Error(tr("This kind of passkey is not known here."));
  return api("POST", "me/passkeys", {
    label,
    answer: {
      id: text(got.rawId),
      client: text(got.response.clientDataJSON),
      device: text(got.response.getAuthenticatorData()),
      key: text(key),
    },
  });
}

/** Signs in, and returns the new session. */
export async function enter() {
  const { question } = await api("POST", "login/passkey/new", {});
  /** @type {any} */
  const got = await navigator.credentials
    .get({
      publicKey: {
        challenge: bytes(question),
        rpId: location.hostname,
        userVerification: "required",
        timeout: 240000,
      },
    })
    .catch((e) => Promise.reject(said(e)));
  return api("POST", "login/passkey", {
    answer: {
      id: text(got.rawId),
      client: text(got.response.clientDataJSON),
      device: text(got.response.authenticatorData),
      signature: text(got.response.signature),
    },
  });
}
