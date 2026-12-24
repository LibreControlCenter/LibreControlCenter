// Pulling the page down reads everything again, the devices first.
import { html, readAgain, store, toast, useEffect, useState } from "./base.js";
import { tr } from "./lang.js";

const FAR = 64; // how far, in pixels, until letting go counts

export function Pull() {
  const [y, setY] = useState(0),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    /** @type {any} */
    let from = null;
    let now = 0;
    const move = (n) => setY((now = n));
    const start = (e) => {
      const free = scrollY <= 0 && e.touches.length === 1 && store.site && !e.target.closest(".sheet, .found, select");
      from = free ? e.touches[0] : null;
    };
    const drag = (e) => {
      if (!from) return;
      const down = e.touches[0].clientY - from.clientY,
        aside = Math.abs(e.touches[0].clientX - from.clientX);
      // Sideways, up or with a second finger it means something else.
      if (e.touches.length > 1 || scrollY > 0 || (!now && (down < 0 || aside > down))) {
        from = null;
        return move(0);
      }
      move(Math.max(0, Math.min(down / 2, FAR + 16)));
    };
    const end = async () => {
      const enough = from && now >= FAR;
      from = null;
      move(0);
      if (!enough) return;
      setBusy(true);
      try {
        await readAgain();
      } catch (/** @type {any} */ e) {
        toast(e.message);
      }
      setBusy(false);
    };
    const stop = () => {
      from = null;
      move(0);
    };
    /** @type {[string, any][]} */
    const on = [
      ["touchstart", start],
      ["touchmove", drag],
      ["touchend", end],
      ["touchcancel", stop],
    ];
    on.forEach(([k, f]) => document.addEventListener(k, f, { passive: true }));
    return () => on.forEach(([k, f]) => document.removeEventListener(k, f));
  }, []);
  return (
    html`<div class=${"pull" + (y ? " held" : "")} role="status" style=${`height:${busy ? 40 : y}px`}>
      ${busy ? tr("Reading…") : y >= FAR ? tr("Let go to read again") : y ? tr("Pull to read again") : ""}
    </div>`
  );
}
