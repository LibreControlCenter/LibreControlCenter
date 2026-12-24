// A German sentence in the search, put into the English words say.js reads.
// Word by word is enough: it only proposes, and names every word that it did
// not understand. What has a name here is left alone, also "Gast" or "Drucker".
// Pure functions, no DOM: tests/say.test.mjs runs them under node.

const TIME = "\\d{1,2}(?::\\d{2})?(?: ?uhr)?";

// Whole turns of phrase first, then the words.
/** @type {[string, string][]} */
const SAID = [
  // What German puts at both ends.
  ["benenn(?:e|en)? (.+?) (?:in|zu) (.+?) um$", "rename $1 to $2"],
  ["nenn(?:e|en)? (.+)$", "call $1"],
  ["start(?:e|en|et)? (.+?) neu", "restart $1"],
  ["(.+?) neu ?starten", "restart $1"],
  ["w(?:irf|erfe) (.+?) (?:raus|hinaus|aus dem w-?lan)", "kick $1"],
  ["(.+?) (?:rauswerfen|hinauswerfen)", "kick $1"],
  ["leit(?:e|en)? (.+?) (?:weiter|um)(?= |$)", "forward $1"],
  ["(.+?) (?:weiterleiten|umleiten)", "forward $1"],
  ["weck(?:e|en)? (.+?) auf(?= |$)", "wake $1"],
  ["(.+?) (?:auf)?wecken", "wake $1"],
  ["(.+?) pausieren", "pause $1"],
  ["(.+?) verschieben", "move $1"],
  // When.
  ["(?:in der|die|jede) nacht", "at night"],
  ["nachts", "at night"],
  ["(?:am|jedes) wochenende", "on weekends"],
  ["wochenends?", "weekends"],
  ["(?:an )?(?:schultagen|werktagen|wochentagen)|werktags|wochentags|unter der woche", "on weekdays"],
  ["montags?", "monday"],
  ["dienstags?", "tuesday"],
  ["mittwochs?", "wednesday"],
  ["donnerstags?", "thursday"],
  ["freitags?", "friday"],
  ["samstags?|sonnabends?", "saturday"],
  ["sonntags?", "sunday"],
  ["bis (?:morgen fr(?:ü|ue)h|zum morgen|morgen)", "until tomorrow"],
  ["(?:f(?:ü|ue)r )?heute", "for today"],
  ["(?:f(?:ü|ue)r )?eine halbe stunde", "for half an hour"],
  ["(?:f(?:ü|ue)r )?eine stunde", "for an hour"],
  ["(?:f(?:ü|ue)r )?(\\d+) ?(?:stunden?|std)", "for $1 hours"],
  ["(?:f(?:ü|ue)r )?(\\d+) ?(?:minuten?|min)", "for $1 minutes"],
  ["(?:f(?:ü|ue)r )?(\\d+) ?tagen?|(?:f(?:ü|ue)r )?(\\d+) ?tage?", "for $1$2 days"],
  ["(?:f(?:ü|ue)r )?eine woche", "for 1 week"],
  ["(?:f(?:ü|ue)r )?(\\d+) ?wochen?", "for $1 weeks"],
  [`(?:zwischen|von|ab)? ?(${TIME}) (?:bis|und) (${TIME})`, "from $1 to $2"],
  ["ab (?=\\d)", "after "],
  ["bis", "until"],
  // Who comes in.
  ["(?:neue[rn]?|unbekannte[rn]?|fremde[rn]?) (?:ger(?:ä|ae)te?|leute|handys?)", "new devices"],
  ["(?:m(?:ü|ue)ssen|sollen) warten|auf (?:ein ja|freigabe|erlaubnis) warten", "wait"],
  ["(?:neue[rn]?|lade|erstelle|mach(?:e)?)(?: eine[nr]?)?(?: neuen)? (?:gast|besucher)(?! ?w-?lan|-)", "new guest"],
  ["(?:neue[rsn]?|erstelle|mach(?:e)?)(?: eine?[nr]?)?(?: neue[rsn]?)? (?:zugang|benutzer|login)", "new login"],
  ["(?:neues|erstelle|mach(?:e)?)(?: ein)?(?: neues)? zertifikat", "new certificate"],
  ["(?:neues|erstelle|mach(?:e)?)(?: ein)?(?: neues)? netz(?:werk)?", "new network"],
  ["(?:mit (?:dem )?namen|namens)", "named"],
  // What to do.
  ["entsperr(?:e|en)?", "unban"],
  ["verbann(?:e|en)?", "ban"],
  ["pausier(?:e|en)?|pause f(?:ü|ue)r", "pause"],
  ["(?:sperr|blockier)(?:e|en|t)?|gesperrt|blockiert|verbiet(?:e|en)?|verboten", "block"],
  ["erlaub(?:e|en|t)?|(?:gib|gebe) (.+?) frei", "allow $1"],
  ["verschieb(?:e|en)?|schieb(?:e|en)?", "move"],
  ["(?:ö|oe)ffn(?:e|en)?", "open"],
  ["schlie(?:ß|ss)(?:e|en)?", "close"],
  ["versteck(?:e|en|t)?", "hide"],
  ["zeig(?:e|en|t)?|sichtbar", "show"],
  ["(?:schalt(?:e|en)?|stell(?:e|en)?|dreh(?:e|en)?)", "switch"],
  ["mach(?:e|en)?", "make"],
  ["ausschalten|abschalten|ausmachen|deaktivier(?:e|en)?|aus|ab", "off"],
  ["einschalten|anschalten|anmachen|aktivier(?:e|en)?|an|ein", "on"],
  ["(?:darf|d(?:ü|ue)rfen|kann|k(?:ö|oe)nnen)", "may"],
  ["nie(?:mals)?", "never"],
  ["nicht", "not"],
  ["kein(?:e|en|er|em)?", "no"],
  ["ohne", "without"],
  ["nur", "only"],
  ["(?:außer|ausser|bis auf|ausgenommen)(?: f(?:ü|ue)r)?", "except"],
  // What of it.
  ["werbe(?:blocker|filter)|werbung blockieren", "ad blocker"],
  ["werbung", "ads"],
  ["(?:bekannte )?angreifer", "attackers"],
  ["(?:ins|im|das|vom) internet", "internet"],
  ["online gehen|online", "online"],
  ["passwort", "password"],
  ["kanal", "channel"],
  ["automatisch", "auto"],
  ["ports? (\\d[\\d-]*) (?:an|auf|zu|zum|nach)", "port $1 to"],
  ["(?:umbenennen)", "rename"],
  ["ping(?:e|en)?", "ping"],
  ["weck(?:e|en)?", "wake"],
  ["(?:dhcp-?)?bereich", "range"],
  // Kinds of devices and networks, when nothing here has that name.
  ["fernseher", "tv"],
  ["drucker", "printer"],
  ["handy|telefon", "phone"],
  ["rechner|computer", "pc"],
  ["konsole", "console"],
  ["kamera", "camera"],
  ["staubsauger(?:roboter)?|saugroboter", "vacuum"],
  ["waschmaschine", "washer"],
  ["g(?:ä|ae)ste-?(?: ?w-?lan)", "guest wifi"],
  ["g(?:ä|ae)ste(?:netz)?|gast(?:netz)?", "guest"],
  ["w-?lan", "wifi"],
  ["ger(?:ä|ae)te?n?", "devices"],
  ["netz(?:werke?n?)?", "network"],
  ["(?:ü|ue)berall", "everywhere"],
  ["alle[nrs]?|jede[rnms]?", "all"],
  // And what holds it together.
  ["und", "and"],
  ["dann|danach", "then"],
  ["f(?:ü|ue)r", "for"],
  ["von|vom|aus dem", "from"],
  ["nach|zu|zum|zur|ins?|auf|im", "to"],
  ["uhr", ""],
  [
    "der|die|das|den|dem|des|ein|eine[nmrs]?|mein(?:e[nmrs]?)?|unser(?:e[nmrs]?)?|bitte|soll(?:en)?|sein|ist|wird|werden|mal|doch|mit",
    "",
  ],
];
const RULES = SAID.map(
  ([de, en]) =>
    /** @type {[RegExp, string]} */ ([new RegExp(`(?<![\\p{L}\\p{N}_-])(?:${de})(?![\\p{L}\\p{N}_-])`, "giu"), en]),
);

/** The sentence in English. `names`: what is called something here. */
export function inEnglish(text, names = []) {
  /** @type {string[]} */
  const kept = [];
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // What somebody calls a thing from now on is a name too.
  let t = ` ${text} `.replace(
    /( (?:benenne?n? .+? (?:in|zu)|nenne?n? \S+) )(.+?)( um)?\s*$/iu,
    (_, a, name, um) => `${a}\u0001${kept.push(name) - 1}\u0002${um || ""} `,
  );
  for (const n of [...new Set(names.filter((x) => x && x.length > 1))].sort((a, b) => b.length - a.length))
    t = t.replace(
      new RegExp(`(?<![\\p{L}\\p{N}_-])${esc(n)}(?![\\p{L}\\p{N}_-])`, "giu"),
      (m) => `\u0001${kept.push(m) - 1}\u0002`,
    );
  // One sentence of several after the other: what stands at both ends of one must not reach into the next.
  t = t
    .split(/([,;]| dann | und (?=\p{L}))/iu)
    .map((part, i) => {
      if (i % 2) return part;
      let p = part.trim();
      for (const [re, en] of RULES) p = p.replace(re, en).replace(/  +/g, " ").trim();
      return ` ${p} `;
    })
    .join("")
    .replace(/ und /gi, " and ")
    .replace(/ dann /gi, " then ");
  // Without the name "the console" is the PlayStation, with it "Konsole" is what it was.
  return t
    .replace(/\u0001(\d+)\u0002/g, (_, i) => kept[+i])
    .replace(/ +/g, " ")
    .trim();
}
