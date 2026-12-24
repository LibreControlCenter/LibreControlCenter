// What the second of two controllers shows: how it is, and the way to take over.
const $ = (id) => /** @type {HTMLElement} */ (document.getElementById(id));
const form = /** @type {HTMLFormElement} */ ($("take"));
const ago = (t) => {
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 90) return `${Math.round(s)} seconds ago`;
  if (s < 5400) return `${Math.round(s / 60)} minutes ago`;
  return new Date(t * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
};
let sure = false,
  busy = false;

const say = (text) => {
  $("err").textContent = text;
  $("err").hidden = !text;
};

async function look() {
  if (busy) return;
  try {
    const r = await fetch("../api/second"),
      s = await r.json();
    if (!r.ok || !s.role) return location.replace("../next/"); // it is the first now
    $("how").textContent = s.silent
      ? s.copied
        ? "The first one does not answer."
        : "Nothing was copied yet."
      : "The first one is there. This one has a copy of all of it.";
    $("more").textContent = [
      s.silent && `${s.silent[0].toUpperCase()}${s.silent.slice(1)}.`,
      s.copied && `Last heard of ${ago(s.heard)}.`,
      s.problems && `${s.problems} ${s.problems === 1 ? "thing" : "things"} would be in the way. The first one says what, under Settings.`,
    ]
      .filter(Boolean)
      .join(" ");
    /** @type {HTMLAnchorElement} */ ($("first")).href = s.first;
    $("page").hidden = false;
  } catch {
    if (!$("page").hidden) $("how").textContent = "This one does not answer.";
  }
}

$("begin").onclick = () => {
  $("begin").hidden = true;
  form.hidden = false;
  form.elements.namedItem("name")?.["focus"]();
};

form.onsubmit = async (e) => {
  e.preventDefault();
  const button = /** @type {HTMLButtonElement} */ (form.querySelector("button")),
    v = Object.fromEntries(new FormData(form));
  busy = button.disabled = true;
  say("");
  try {
    const r = await fetch("../api/second/take", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...v, sure }),
      }),
      got = await r.json();
    if (!r.ok) throw new Error(typeof got.detail === "string" ? got.detail : "It needs a name and a password.");
    if (got.code) {
      $("code").hidden = false;
      say("Now the code from the app on your phone.");
    } else if (got.silent) {
      sure = true;
      $("what").textContent =
        `The first one does not answer. What was changed there after ${new Date(got.heard * 1000).toLocaleTimeString("en-GB")} is not in the copy. If it comes back, it becomes the second by itself.`;
      button.textContent = "Take over all the same";
    } else {
      $("how").textContent = "Taking over…";
      form.hidden = true;
      $("more").textContent = "";
      setTimeout(look, 4000);
    }
  } catch (/** @type {any} */ x) {
    say(x.message);
  }
  busy = button.disabled = false;
};

look();
setInterval(look, 5000);
