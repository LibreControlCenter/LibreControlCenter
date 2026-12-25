// What one device needs: watched for 14 days, and then rules that allow that and nothing else.
import { Err, Remove, api, get, html, href, may, nick, save, store, useApi, useSaver, useState } from "./base.js";
import { list, ruleParts } from "./net.js";
import { listWords } from "./rulepart.js";
import { fromServer, loc, many, tr } from "./lang.js";

const day = (t) => new Date(t * 1000).toLocaleDateString(loc, { day: "numeric", month: "long" });
const sentence = (t) => t[0].toUpperCase() + t.slice(1) + ".";
const left = (x) => Math.max(1, Math.ceil((x.until - Date.now() / 1000) / 86400));

/** What is noted about this one, for the line it stands behind. */
export function useLearned(macs) {
  const [n, setN] = useState(0),
    [all] = useApi(may("everything") ? "learn" : null, [n]);
  return [(all || []).find((x) => macs.includes(x.mac)), () => setN((v) => v + 1)];
}
export const learnWords = (x) =>
  !x ? tr("not watched") : x.done ? tr("the rules are ready") : many(left(x), "one more day", "{0} more days");

function Rules({ x }) {
  const s = useSaver(),
    [n, setN] = useState(0),
    [p, why] = useApi(`learn/${x.mac}`, [n]),
    ops = p ? p.ops.filter((o) => o.op === "put") : [];
  if (!p) return html`<p class="hint">${why || tr("Loading…")}</p>`;
  if (!ops.length && !x.done) return html`<p class="hint">Nothing was seen of it yet.</p>`;
  return (
    html`
      ${ops.map(({ key, value: r }) => {
        const to = ruleParts(r, nick, listWords),
          names = list(r.dest_name);
        return (
          html`<div class="svc pair" key=${key}>
            <span>
              <b>${r.target === "REJECT" ? tr("everything else") : names.length ? names.join(", ") : to.to}</b>
              <small>${r.target === "REJECT" ? "" : to.what || tr("everything")}</small>
            </span>
            <em class=${r.target === "REJECT" ? "bad" : ""}>${r.target === "REJECT" ? tr("refused") : tr("allowed")}</em>
          </div>`
        );
      })}
      ${p.but.map((t) => (
        html`<p class="warn" key=${t}>
          ${sentence(fromServer(t))}
        </p>`
      ))}
      ${p.taken && html`<p class="hint">The rules are saved. Once they are applied, what was noted is deleted.</p>`}
      ${x.done && ops.length > 0 && !p.taken && (
        html`<button
          type="button"
          class="btn go wide"
          disabled=${s.busy}
          onClick=${() =>
            s.run(async () => {
              await save(p.ops, `Rules for what ${x.name} needs`);
              setN(n + 1);
            })
          }
        >
          Take these rules
        </button>`
      )}
      <${Err} onReset=${s.error && s.clear}>${s.error}<//>
    `
  );
}

export function Learn({ c, x, again }) {
  const s = useSaver(),
    ready = get(store.doc, "detection.names") && get(store.doc, "detection.connections");
  if (!x)
    return (
      html`
        <p>
          For 14 days it is noted which names it looks up and whom it reaches. Then there are rules here that let it do that and nothing else. Nothing changes by itself.
        </p>
        <p class="hint">
          Good for a camera, a plug or a television. A phone or a computer reaches too much for that. What it does only once a year is not in it.
        </p>
        ${ready ? (
          html`<button
            type="button"
            class="btn go wide"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                await api("POST", `sites/${store.site}/learn`, { mac: c.mac });
                again();
              })
            }
          >
            Watch it for 14 days
          </button>`
        ) : (
          html`<a class="btn wide" href=${href("detection")}>
            Switch on names and connections first
          </a>`
        )}
        <${Err} onReset=${s.error && s.clear}>${s.error}<//>
      `
    );
  return (
    html`
      <p>
        ${x.done
          ? tr`Watched from ${day(x.since)} to ${day(x.until)}. This is what it needed:`
          : tr`Watched since ${day(x.since)}, until ${day(x.until)}. So far it needs:`}
      </p>
      ${!x.done && !ready && html`<p class="warn">Names or connections are switched off, so nothing is noted right now.</p>`}
      <${Rules} x=${x} />
      <${Remove}
        label=${x.done ? tr("Forget what was noted") : tr("Stop and forget")}
        sure="Everything that was noted about it is deleted. Rules you took stay."
        onDo=${async () => {
          await api("DELETE", `sites/${store.site}/learn/${x.mac}`);
          again();
        }}
      />
    `
  );
}
