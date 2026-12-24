// Groups: who is in one, and what holds for all of them.
import {
  Err,
  Field,
  Icon,
  Remove,
  color,
  edit,
  href,
  html,
  item,
  items,
  nick,
  save,
  store,
  toast,
  useSaver,
  useState,
  turn,
} from "./base.js";
import { WayOut, wayWords } from "./exits.js";
import { Limits, limitWords } from "./limits.js";
import { liveOf, netOf } from "./map.js";
import { list, off } from "./net.js";
import { Lines, Sheet } from "./parts.js";
import { Answers, Pause, answerWords, at, macsOf, membersOf, pausedTill, who } from "./people.js";
import { AddRule, Line, ruleSheet, whenWords } from "./rules.js";
import { tr } from "./lang.js";

// --- groups -------------------------------------------------------------------------------

const nameFor = (v, self) => {
  if (!v || v.length > 40 || v.includes("@")) throw new Error(tr("1 to 40 characters, without @."));
  if (v !== self && (item("groups", v) || item("clients", v) || item("networks", v)))
    throw new Error(tr`${v} is already taken.`);
  return v;
};

export const nights = (ref) =>
  items("rules").filter(
    (r) =>
      !off(r) &&
      r.dest === "wan" &&
      list(r.src_mac).includes(ref) &&
      (r.start_time || r.stop_time || list(r.weekdays).length),
  );

export function GroupPage({ g, open }) {
  const ref = "@" + g.name,
    m = membersOf(ref),
    macs = m.flatMap(macsOf),
    here = m.filter(liveOf),
    night = nights(ref),
    mine = items("rules").filter((r) => [r.src_mac, r.src_ip, r.dest_ip].some((v) => list(v).includes(ref)));
  return (
    html`<div class="page">
      <header class="title">
        <a class="round" href=${href("devices")} aria-label="All clients">
          <${Icon} name="back" />
        </a>
        <h1>${g.name}</h1>
        <p>
          ${m.length
            ? tr`${m.length} ${m.length > 1 ? tr("devices") : tr("device")}, ${here.length} here`
            : tr("No members yet")}
        </p>
      </header>
      <${Lines}
        open=${open}
        groups=${[
          {
            rows: [
              {
                id: "who",
                label: tr("Members"),
                icon: "people",
                says: m.map((c) => nick(c.name)).join(", ") || tr("none yet"),
                body: () => (
                  html`<div class="f">
                    <span class="l">Tap to add or take out</span>
                    <div class="choice">
                      ${items("clients").map((c) => {
                        const on = g.members.includes(c.name);
                        return (
                          html`<button
                            type="button"
                            class="net"
                            style=${`--c:${color(netOf(c))}`}
                            aria-pressed=${on}
                            onClick=${() =>
                              edit("groups", g.name, {
                                members: on ? g.members.filter((x) => x !== c.name) : [...g.members, c.name],
                              }).catch((e) => toast(e.message))
                            }
                          >
                            ${nick(c.name)}
                          </button>`
                        );
                      })}
                    </div>
                  </div>`
                ),
              },
              macs.length > 0 && {
                id: "out",
                label: tr("Pause"),
                icon: "pause",
                says: pausedTill(macs)
                  ? tr`no internet until ${at(pausedTill(macs))}`
                  : tr("for a while, starting now"),
                body: () => html`<${OutAll} macs=${macs} name=${g.name} />`,
              },
              {
                id: "hours",
                label: tr("Internet schedule"),
                icon: "clock",
                says: night.length ? whenWords(night[0]) : tr("none"),
                body: () => (
                  html`<div>
                    ${ruleSheet(night.length ? ["rule", "rules", night[0].id] : ["new-rule", "*", "wan", g.name])}
                  </div>`
                ),
              },
              {
                id: "limits",
                label: tr("Speed and time limits"),
                icon: "watch",
                says: limitWords(ref),
                body: () => html`<${Limits} who=${ref} together=${true} />`,
              },
              store.doc.exits && {
                id: "way",
                label: tr("Internet through"),
                icon: "globe",
                says: wayWords(ref),
                body: () => html`<${WayOut} who=${ref} />`,
              },
              {
                id: "answers",
                label: tr("DNS filter"),
                icon: "shield",
                says: answerWords(ref),
                body: () => html`<${Answers} who=${ref} its=${tr("them^for")} />`,
              },
              {
                id: "rules",
                label: tr("Firewall rules"),
                icon: "shield",
                says: mine.length ? `${mine.length}` : tr("none"),
                body: () => (
                  html`
                    ${mine.length ? (
                      html`<div class="rules">
                        ${mine.map((r) => (
                          html`<${Line} r=${r} key=${r.id} />`
                        ))}
                      </div>`
                    ) : (
                      html`<p class="hint">No rule applies to this group.</p>`
                    )}
                    <${AddRule} open=${["new-rule", "*", "wan", g.name]} label="Rule" />
                  `
                ),
              },
              {
                id: "itself",
                label: tr("Name"),
                icon: "gear",
                says: g.name,
                body: () => (
                  html`
                    <${Field}
                      label="Name"
                      value=${g.name}
                      hint="Rules that name it follow."
                      onSave=${async (v) => {
                        nameFor(v, g.name);
                        await save(
                          [{ op: "rename", collection: "groups", key: g.name, to: v }],
                          `Rename ${g.name} to ${v}`,
                        );
                        turn(href("devices", "@" + v) + "?itself");
                      }}
                    />
                    <${Remove}
                      label="Delete this group"
                      sure="The clients stay. Rules that are only about the group go."
                      onDo=${async () => {
                        await save([{ op: "remove", collection: "groups", key: g.name }], `Remove group ${g.name}`);
                        turn(href("devices"));
                      }}
                    />
                  `
                ),
              },
            ],
          },
        ]}
      />
    </div>`
  );
}

function OutAll({ macs, name }) {
  const s = useSaver(),
    till = pausedTill(macs);
  return (
    html`
      ${till ? (
        html`
          <p>No internet until ${at(till)}. It ends by itself.</p>
          <div>
            <button type="button" class="btn go" disabled=${s.busy} onClick=${() => s.run(() => who("free", macs, name))}>
              End it now
            </button>
          </div>
        `
      ) : (
        html`<${Pause} macs=${macs} name=${name} s=${s} />`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

export function NewGroup() {
  const [v, setV] = useState({ name: "", members: [] }),
    s = useSaver();
  return (
    html`<${Sheet} title="New group" sub="Schedules, pauses, firewall rules and the DNS filter can apply to a whole group.">
      <${Field} label="Name" value=${v.name} placeholder="cameras" onSave=${(x) => setV({ ...v, name: x && nameFor(x) })} />
      <div class="f">
        <span class="l">Members</span>
        <div class="choice">
          ${items("clients").map((c) => {
            const on = v.members.includes(c.name);
            return (
              html`<button
                type="button"
                class="net"
                style=${`--c:${color(netOf(c))}`}
                aria-pressed=${on}
                onClick=${() =>
                  setV({ ...v, members: on ? v.members.filter((x) => x !== c.name) : [...v.members, c.name] })
                }
              >
                ${nick(c.name)}
              </button>`
            );
          })}
        </div>
      </div>
      <${Err}>${s.error}<//>
      <button
        type="button"
        class="btn go wide"
        disabled=${s.busy}
        onClick=${() =>
          s.run(async () => {
            nameFor(v.name);
            await save([{ op: "put", collection: "groups", key: v.name, value: v }], `Add group ${v.name}`);
            toast(tr`${v.name} added`);
            turn(href("devices", "@" + v.name));
          })
        }
      >
        Add group
      </button>
    <//>`
  );
}
