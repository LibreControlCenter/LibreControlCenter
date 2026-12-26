// What is handed to others as a file. The network as a document: to look at, to save, to print. The app of Home
// Assistant cannot print, so it is a file that opens anywhere.
import { Err, html, store, useApi } from "./base.js";
import { tr } from "./lang.js";

export function Paper() {
  const [got, error] = useApi("paper");
  const save = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([got.html], { type: "text/html" }));
    a.download = got.name;
    a.click();
  };
  const print = () => {
    const f = /** @type {HTMLIFrameElement} */ (document.querySelector("iframe.paper"));
    f.contentWindow?.print();
  };
  return (
    html`
      <p class="hint">For the drawer: what to do when it is down, and what is where. No passwords in it.</p>
      <div class="row">
        <button type="button" class="btn go" disabled=${!got} onClick=${save}>
          Save the file
        </button>
        <button type="button" class="btn" disabled=${!got} onClick=${print}>
          Print
        </button>
      </div>
      <${Err}>${error}<//>
      ${got && (
        html`<iframe
          class="paper"
          title=${tr`${store.site} on paper`}
          sandbox="allow-same-origin allow-modals"
          srcdoc=${got.html}
        ></iframe>`
      )}
    `
  );
}

/** For whoever helps. It is shown first: nobody should have to believe that nothing private is in it. */
export function Report() {
  const [got, error] = useApi("report");
  const save = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([got.text], { type: "application/json" }));
    a.download = got.name;
    a.click();
  };
  return (
    html`
      <p class="hint">
        For whoever helps you: settings, faults and what happened lately. Names, addresses and passwords are replaced by words like text-3.
      </p>
      <button type="button" class="btn go wide" disabled=${!got} onClick=${save}>
        Save the file
      </button>
      <${Err}>${error}<//>
      ${got && (
        html`<pre class="out" aria-label="What is in it">
          ${got.text}
        </pre>`
      )}
    `
  );
}
