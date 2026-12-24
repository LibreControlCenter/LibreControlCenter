// One change to the site in a few words.
import { tr } from "./lang.js";
const NOUN = {
  networks: tr("Network"),
  clients: tr("Client"),
  groups: tr("Group"),
  devices: tr("Device"),
  wlans: tr("Wi-Fi"),
  rules: tr("Rule"),
  redirects: tr("Port forward"),
};
const val = (v) =>
  v === null || v === undefined
    ? tr("nothing")
    : v === true
      ? tr("on")
      : v === false
        ? tr("off")
        : typeof v !== "object"
          ? String(v)
          : v.$secret
            ? tr("a password")
            : Array.isArray(v)
              ? v.length
                ? v.map((x) => (typeof x === "object" ? Object.values(x).join(tr(" to ")) : x)).join(", ")
                : tr("nothing")
              : Object.entries(v)
                  .map(([k, x]) => `${k} ${val(x)}`)
                  .join(", ");
export const title = (c) =>
  c.secret
    ? tr`Password ${c.secret}`
    : c.section
      ? c.section.replace(/_/g, " ")
      : c.key
        ? `${NOUN[c.collection]} ${c.key}`
        : tr`Order: ${NOUN[c.collection]}`;
export { val };
export function changeWords(c) {
  const f = c.fields || [];
  return `${title(c)}${c.op === "added" ? tr(" comes back") : c.op === "removed" ? tr(" goes") : f.length === 1 ? `: ${f[0].field.replace(/[._]/g, " ")} ${val(f[0].new)}` : f.length ? `: ${f.map((x) => x.field.split(".").pop().replace(/_/g, " ")).join(", ")}` : ""}`;
}
