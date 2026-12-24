// How the page looks in this browser, and what the site is called.
import { Choice, Field, editSection, html, look, setLook, store } from "./base.js";
import { LANGS, tr } from "./lang.js";

export const lookWords = () => {
  const l = look();
  return [{ auto: tr("system theme"), dark: tr("dark"), light: tr("light") }[l.theme], l.size > 1 && tr("larger")]
    .filter(Boolean)
    .join(", ");
};
export function Look() {
  const l = look();
  return (
    html`
      <${Field}
        label="Name of this site"
        value=${store.doc.title || ""}
        placeholder=${store.doc.name}
        onSave=${(v) => editSection("title", v || undefined)}
      />
      <div class="also">
        <h4>Only in this browser</h4>
        <${Choice}
          label="Language"
          value=${LANGS[l.lang] ? l.lang : "en"}
          options=${Object.entries(LANGS)}
          onSave=${(lang) => {
            setLook({ lang });
            location.reload();
          }}
        />
        <${Choice}
          label="Theme"
          value=${l.theme}
          options=${[
            ["auto", tr("System")],
            ["dark", tr("Dark")],
            ["light", tr("Light")],
          ]}
          onSave=${(theme) => setLook({ theme })}
        />
        <${Choice}
          label="Size"
          value=${l.size}
          options=${[
            [1, tr("Normal")],
            [1.12, tr("Larger")],
            [1.25, tr("Largest")],
          ]}
          onSave=${(size) => setLook({ size })}
        />
      </div>
    `
  );
}
