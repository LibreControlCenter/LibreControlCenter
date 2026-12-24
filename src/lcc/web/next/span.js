// One time for the pages that look back: what is picked on one is picked on all.
import { html, set, store, useApi } from "./base.js";
import { tr } from "./lang.js";

const SPANS = [
  [1, "1 h"],
  [24, "24 h"],
  [168, tr("7 days")],
];
export const span = () => store.span || 24;

export const Span = () => (
  html`<div class="seg" role="group" aria-label="Time">
    ${SPANS.map(([h, t]) => (
      html`<button type="button" aria-pressed=${h === span()} onClick=${() => set({ span: h })}>
        ${t}
      </button>`
    ))}
  </div>`
);

const minute = () => (store.live ? Math.round(store.live.time / 60) : 0);

// The last day or week as the records have it; the hour comes with the live data.
export const useLately = (hours = span()) => useApi(`lately?days=${hours > 24 ? 7 : 1}`, [Math.floor(minute() / 5)])[0];
export { minute };
