// The form controls. A control saves by itself when you leave it, and shows the
// engine's own words right there if it says no.
import { useState } from "preact/hooks";
import { html, saveSecret, store, toast } from "./store.js";
import { Icon } from "./wear.js";
import { tr } from "./lang.js";

// --- controls ---------------------------------------------------------------------------

// Runs a save, keeps its error for the control that caused it.
export function useSaver() {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(null);
  const run = async (fn) => {
    setBusy(true);
    try {
      await fn();
      setError(null);
      return true;
    } catch (/** @type {any} */ e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run, clear: () => setError(null) };
}

export const Err = ({ children, onReset }) =>
  children ? (
    html`<div class="err" role="alert">
      <span>${children}</span>
      ${onReset && (
        html`<button type="button" class="link" onClick=${onReset}>
          Put it back
        </button>`
      )}
    </div>`
  ) : null;

export function Card({ title, children, side, id, tone }) {
  return (
    html`<section class=${"card" + (tone ? " " + tone : "")} id=${id}>
      ${title && (
        html`<header>
          <h3>${title}</h3>
          ${side}
        </header>`
      )}
      ${children}
    </section>`
  );
}

export function Field({
  label,
  value,
  onSave,
  hint,
  prefix,
  suffix,
  type = "text",
  mode,
  placeholder,
  options,
  children,
}) {
  const [draft, setDraft] = useState(null),
    s = useSaver();
  const shown = draft ?? value ?? "";
  const commit = async () => {
    if (draft === null) return;
    const v = String(draft).trim();
    if (v === String(value ?? "") && !s.error) return setDraft(null);
    if (await s.run(() => onSave(v))) setDraft(null);
  };
  const reset = () => {
    setDraft(null);
    s.clear();
  };
  const listId = options && "dl-" + label.replace(/\W/g, "");
  return (
    html`<div class=${"f" + (s.error ? " bad" : "") + (s.busy ? " busy" : "")}>
      <label>
        <span class="l">${label}</span>
        <span class="box">
          ${prefix && html`<span class="fix">${prefix}</span>`}
          <input
            aria-label=${label}
            aria-invalid=${s.error ? "true" : undefined}
            type=${type}
            value=${shown}
            inputmode=${mode}
            placeholder=${placeholder}
            autocapitalize="off"
            autocomplete="off"
            autocorrect="off"
            spellcheck=${false}
            list=${listId}
            onInput=${(e) => setDraft(e.target.value)}
            onBlur=${commit}
            onKeyDown=${(e) => {
              if (e.key === "Enter") e.target.blur();
              if (e.key === "Escape") reset();
            }}
          />
          ${suffix && html`<span class="fix">${suffix}</span>`}
        </span>
      </label>
      ${options && (
        html`<datalist id=${listId}>
          ${options.map((o) => (
            html`<option value=${o} />`
          ))}
        </datalist>`
      )}
      ${children}
      ${hint && html`<p class="hint">${hint}</p>`}
      <${Err} onReset=${reset}>${s.error}<//>
    </div>`
  );
}

const OTHER = "another…";

export const whole = (v, min, max, what = tr("It")) => {
  if (!/^\d+$/.test(v) || +v < min || +v > max) throw new Error(tr`${what} is a whole number from ${min} to ${max}.`);
  return +v;
};

export const Num = ({ min = 0, max = 1e9, onSave, label, ...rest }) => (
  html`<${Field} ...${rest} label=${label} mode="numeric" onSave=${(v) => onSave(whole(v, min, max, label))} />`
);

export function Switch({ label, on, onSave, hint, sub, disabled }) {
  const s = useSaver();
  return (
    html`<div class=${"f sw" + (s.busy ? " busy" : "")}>
      <button
        type="button"
        role="switch"
        aria-checked=${!!on}
        disabled=${disabled || s.busy}
        onClick=${() => s.run(() => onSave(!on))}
      >
        <span class="t">
          <span class="l">${label}</span>
          ${sub && html`<span class="sub">${sub}</span>`}
        </span>
        <i class="knob"></i>
      </button>
      ${hint && html`<p class="hint">${hint}</p>`}
      <${Err} onReset=${s.error && s.clear}>${s.error}<//>
    </div>`
  );
}

// For a choice that is not the end of it: `other` is [what to type, how to read it].
function Other({ label, other, onSave, close }) {
  return (
    html`<${Field}
      label=${tr`${label}, another`}
      value=""
      placeholder=${other[0]}
      onSave=${async (v) => {
        if (v) await onSave(other[1](v));
        close();
      }}
    />`
  );
}

export function Pick({ label, value, options, onSave, hint, other }) {
  const s = useSaver(),
    [typing, setTyping] = useState(false);
  const known = options.some(([v]) => String(v ?? "") === String(value ?? ""));
  return (
    html`<div class=${"f" + (s.error ? " bad" : "") + (s.busy ? " busy" : "")}>
      <label>
        <span class="l">${label}</span>
        <span class="box sel">
          <select
            aria-label=${label}
            value=${value ?? ""}
            onChange=${async (e) => {
              if (e.target.value === OTHER) {
                e.target.value = value ?? "";
                return setTyping(true);
              }
              const o = options.find(([v]) => String(v ?? "") === e.target.value);
              if (!(await s.run(() => onSave(o[0])))) e.target.value = value ?? "";
            }}
          >
            ${!known && (
              html`<option value=${value ?? ""} selected>
                ${String(value ?? "choose")}
              </option>`
            )}
            ${options.map(([v, l]) => (
              html`<option value=${v ?? ""} selected=${String(v ?? "") === String(value ?? "")}>
                ${l}
              </option>`
            ))}
            ${other && html`<option value=${OTHER}>Another…</option>`}
          </select>
        </span>
      </label>
      ${typing && html`<${Other} label=${label} other=${other} onSave=${onSave} close=${() => setTyping(false)} />`}
      ${hint && html`<p class="hint">${hint}</p>`}
      <${Err} onReset=${s.error && s.clear}>${s.error}<//>
    </div>`
  );
}

// A few choices, all in sight. `multi` lets several be on.
export function Choice({ label, value, options, onSave, hint, multi, other }) {
  const s = useSaver(),
    [typing, setTyping] = useState(false);
  const on = (v) => (multi ? (value || []).includes(v) : value === v);
  const next = (v) =>
    !multi ? v : on(v) ? value.filter((x) => x !== v) : options.map(([o]) => o).filter((o) => o === v || on(o));
  return (
    html`<div class=${"f" + (s.busy ? " busy" : "")}>
      ${label && html`<span class="l">${label}</span>`}
      <div class="choice" role="group" aria-label=${label}>
        ${options.map(([v, l]) => (
          html`<button
            type="button"
            aria-pressed=${on(v)}
            disabled=${s.busy}
            onClick=${() => (multi || !on(v)) && s.run(() => onSave(next(v)))}
          >
            ${l}
          </button>`
        ))}
        ${other && (
          html`<button type="button" aria-expanded=${typing} onClick=${() => setTyping(!typing)}>
            Another…
          </button>`
        )}
      </div>
      ${typing && html`<${Other} label=${label} other=${other} onSave=${onSave} close=${() => setTyping(false)} />`}
      ${hint && html`<p class="hint">${hint}</p>`}
      <${Err} onReset=${s.error && s.clear}>${s.error}<//>
    </div>`
  );
}

// A list of short values: each with its own ×, and a box to add one.
export function Items({
  label,
  value,
  onSave,
  hint,
  placeholder,
  options,
  show = (v) => v,
  check = (v) => v,
  mode,
  free,
}) {
  const [draft, setDraft] = useState(""),
    s = useSaver(),
    have = value || [];
  const add = async (v) => {
    v = v.trim();
    if (!v) return;
    if (
      await s.run(async () => {
        const x = check(v);
        if (!have.includes(x)) await onSave([...have, x]);
      })
    )
      setDraft("");
  };
  const left = options && options.filter(([v]) => !have.includes(v));
  return (
    html`<div class=${"f" + (s.busy ? " busy" : "")}>
      <span class="l">${label}</span>
      ${have.length > 0 && (
        html`<div class="chips">
          ${have.map((v) => (
            html`<span class="chip">
              ${show(v)}
              <button
                type="button"
                aria-label=${tr("Remove ") + show(v)}
                onClick=${() => s.run(() => onSave(have.filter((x) => x !== v)))}
              >
                <${Icon} name="x" size="18" />
              </button>
            </span>`
          ))}
        </div>`
      )}
      ${options
        ? left.length > 0 && (
            html`<span class="box sel">
              <select
                aria-label=${tr("Add to ") + label}
                value=""
                onChange=${(e) => {
                  add(e.target.value);
                  e.target.value = "";
                }}
              >
                <option value="">${placeholder || tr("Add…")}</option>
                ${left.map(([v, l]) => (
                  html`<option value=${v}>${l}</option>`
                ))}
              </select>
            </span>`
          )
        : ""}
      ${(!options || free) && (
        html`<span class="box">
          <input
            value=${draft}
            placeholder=${free || placeholder}
            aria-label=${(options ? tr("Type one for ") : tr("Add to ")) + label}
            inputmode=${mode}
            autocapitalize="off"
            autocomplete="off"
            spellcheck=${false}
            onInput=${(e) => setDraft(e.target.value)}
            onKeyDown=${(e) => e.key === "Enter" && add(draft)}
            onBlur=${() => add(draft)}
          />
          <button type="button" class="in" onClick=${() => add(draft)}>
            Add
          </button>
        </span>`
      )}
      ${hint && html`<p class="hint">${hint}</p>`}
      <${Err}
        onReset=${
          s.error &&
          (() => {
            s.clear();
            setDraft("");
          })
        }
      >
        ${s.error}
      <//>
    </div>`
  );
}

// A password or hash. The controller never gives one back, so it can only be replaced.
export function Secret({ label, node, name, onName, hint, check = (v) => v, make, hashed }) {
  const [draft, setDraft] = useState(""),
    [seen, setSeen] = useState(false),
    s = useSaver();
  const ref = node && node.$secret,
    isSet = ref ? (store.secrets.find((x) => x.name === ref) || {}).set : !!node;
  const put = () =>
    s.run(async () => {
      const v = check(draft.trim());
      await saveSecret(ref || name, v, hashed);
      if (!ref) await onName({ $secret: name });
      setDraft("");
      toast(tr("Password saved"));
    });
  return (
    html`<div class=${"f" + (s.error ? " bad" : "") + (s.busy ? " busy" : "")}>
      <label>
        <span class="l">${label}</span>
        <span class="box">
          <input
            aria-label=${label}
            type=${seen ? "text" : "password"}
            value=${draft}
            placeholder=${isSet ? tr("Set. Type a new one to replace it") : tr("Not set yet")}
            autocomplete="new-password"
            autocapitalize="off"
            spellcheck=${false}
            onInput=${(e) => setDraft(e.target.value)}
            onKeyDown=${(e) => e.key === "Enter" && put()}
          />
        </span>
      </label>
      <div class="row">
        ${make && (
          html`<button
            type="button"
            class="btn small"
            onClick=${() => {
              setDraft(make());
              setSeen(true);
            }}
          >
            Make one up
          </button>`
        )}
        ${draft && (
          html`
            <button type="button" class="btn small" onClick=${() => setSeen(!seen)}>
              ${seen ? tr("Hide") : tr("Show")}
            </button>
            <button type="button" class="btn small go" onClick=${put}>
              Save password
            </button>
          `
        )}
      </div>
      ${hint && html`<p class="hint">${hint}</p>`}
      <${Err}
        onReset=${
          s.error &&
          (() => {
            s.clear();
            setDraft("");
          })
        }
      >
        ${s.error}
      <//>
    </div>`
  );
}

// Something that takes things away: the first tap asks, the second does it.
export function Remove({ label, sure, onDo }) {
  const [asked, setAsked] = useState(false),
    s = useSaver();
  return (
    html`<div class="f">
      ${asked ? (
        html`
          <p class="hint strong">${sure}</p>
          <div class="row">
            <button
              type="button"
              class="btn"
              onClick=${() => {
                setAsked(false);
                s.clear();
              }}
            >
              Keep it
            </button>
            <button type="button" class="btn danger" disabled=${s.busy} onClick=${() => s.run(onDo)}>
              ${label}
            </button>
          </div>
        `
      ) : (
        html`<button type="button" class="btn danger" onClick=${() => setAsked(true)}>
          ${label}
        </button>`
      )}
      <${Err}>${s.error}<//>
    </div>`
  );
}
