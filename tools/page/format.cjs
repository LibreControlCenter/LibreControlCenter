// Formats the page's files. Prettier does not look into html`…`, so that is made
// JSX, formatted and made html`…` again. Nothing is written that does not compile
// to the same calls as before.
const { parse } = require("@babel/parser"),
  traverse = require("@babel/traverse").default,
  babel = require("@babel/core"),
  generate = require("@babel/generator").default;
const prettier = require("prettier"),
  fs = require("fs");
const isHtml = (n) => n && n.type === "TaggedTemplateExpression" && n.tag.name === "html";
const kids = (n) => {
  const out = [];
  for (const k in n) {
    if (
      [
        "loc",
        "start",
        "end",
        "leadingComments",
        "trailingComments",
        "innerComments",
        "extra",
        "errors",
        "comments",
        "tokens",
      ].includes(k)
    )
      continue;
    const v = n[k];
    for (const x of Array.isArray(v) ? v : [v]) if (x && typeof x.type === "string") out.push(x);
  }
  return out.sort((a, b) => a.start - b.start);
};

// source of a node with every html`…` in it made JSX
function toJsx(src, node) {
  if (isHtml(node)) return template(src, node.quasi);
  let out = "",
    at = node.start;
  for (const k of kids(node)) {
    if (k.start < at) continue;
    out += src.slice(at, k.start) + toJsx(src, k);
    at = k.end;
  }
  return out + src.slice(at, node.end);
}
function template(src, q) {
  // a flat list of characters and holes
  const s = [];
  q.quasis.forEach((x, i) => {
    s.push(...x.value.raw);
    if (i < q.expressions.length) s.push({ hole: q.expressions[i] });
  });
  let i = 0;
  const hole = (h) => toJsx(src, h.hole),
    ws = (c) => typeof c === "string" && /\s/.test(c),
    is = (t) => s.slice(i, i + t.length).join("") === t && s.slice(i, i + t.length).every((c) => typeof c === "string");
  const attrText = (h) => `{${hole(h)}}`;
  function children(end) {
    const out = [];
    let text = "";
    const flush = () => {
      const t = text.replace(/^\s*\n\s*|\s*\n\s*$/g, "");
      text = "";
      if (t) out.push({ t });
    };
    while (i < s.length) {
      const c = s[i];
      if (typeof c !== "string") {
        flush();
        out.push({ e: hole(c) });
        i++;
        continue;
      }
      if (is("<!--")) {
        while (!is("-->")) i++;
        i += 3;
        continue;
      }
      if (is("</")) {
        flush();
        if (!end) throw new Error("closing what was not opened");
        while (s[i] !== ">") i++;
        i++;
        return out;
      }
      if (c === "<") {
        flush();
        out.push(element());
        continue;
      }
      text += c;
      i++;
    }
    flush();
    if (end) throw new Error("not closed");
    return out;
  }
  function element() {
    i++;
    let name = "";
    if (typeof s[i] !== "string") {
      name = hole(s[i]);
      i++;
      if (!/^[A-Z][\w]*$|^[\w]+(\.[\w]+)+$/.test(name)) throw new Error("tag " + name);
    } else while (typeof s[i] === "string" && !/[\s>\/]/.test(s[i])) name += s[i++];
    const attrs = [];
    for (;;) {
      while (ws(s[i])) i++;
      if (is("/>")) {
        i += 2;
        return { name, attrs, self: true, kids: [] };
      }
      if (s[i] === ">") {
        i++;
        return { name, attrs, kids: children(true) };
      }
      if (is("...")) {
        i += 3;
        attrs.push(`{...${hole(s[i])}}`);
        i++;
        continue;
      }
      let a = "";
      while (typeof s[i] === "string" && !/[\s=>]/.test(s[i]) && !is("/>")) a += s[i++];
      if (s[i] !== "=") {
        attrs.push(a);
        continue;
      }
      i++;
      if (typeof s[i] !== "string") {
        attrs.push(`${a}=${attrText(s[i])}`);
        i++;
        if (s[i] && !ws(s[i]) && s[i] !== ">" && !is("/>")) throw new Error("mixed value " + a);
        continue;
      }
      const qt = s[i];
      if (qt !== '"' && qt !== "'") {
        let v = "";
        while (typeof s[i] === "string" && !/[\s>]/.test(s[i]) && !is("/>")) v += s[i++];
        attrs.push(`${a}="${v}"`);
        continue;
      }
      i++;
      const parts = [];
      let v = "",
        mixed = false;
      while (s[i] !== qt) {
        if (typeof s[i] !== "string") {
          mixed = true;
          v += "${" + hole(s[i]) + "}";
        } else v += s[i];
        i++;
      }
      i++;
      if (mixed) throw new Error("mixed value " + a);
      attrs.push(`${a}="${v}"`);
    }
  }
  const show = (n) =>
    n.t !== undefined
      ? /[{}<>&\\]/.test(n.t) || (/^\s|\s$/.test(n.t) && /^\s*$/.test(n.t))
        ? `{${JSON.stringify(n.t).replace(/\\\\/g, "\\")}}`
        : n.t
      : n.e !== undefined
        ? `{${n.e}}`
        : `<${n.name}${n.attrs.map((a) => " " + a).join("")}${n.self ? " />" : `>${n.kids.map(show).join("")}</${n.name}>`}`;
  const top = children(false);
  return top.length === 1 && top[0].name ? show(top[0]) : `<>${top.map(show).join("")}</>`;
}

// and back
const jsx = (n) => n.type === "JSXElement" || n.type === "JSXFragment";
function back(src, node) {
  if (jsx(node)) return "html`" + inside(src, node) + "`";
  let out = "",
    at = node.start;
  for (const k of kids(node)) {
    if (k.start < at) continue;
    out += src.slice(at, k.start) + back(src, k);
    at = k.end;
  }
  return out + src.slice(at, node.end);
}
const tagOf = (src, n) => {
  const t = src.slice(n.start, n.end);
  return /^[A-Z]|\./.test(t) ? "${" + t + "}" : t;
};
function inside(src, n) {
  if (n.type === "JSXText")
    return src
      .slice(n.start, n.end)
      .replace(/(\S)[ \t]*\n\s*(?=\S)/g, "$1 ")
      .replace(/`/g, "\\`");
  if (n.type === "JSXExpressionContainer") {
    let e =
      src.slice(n.start + 1, n.expression.start) + back(src, n.expression) + src.slice(n.expression.end, n.end - 1);
    return "${" + e + "}";
  }
  if (n.type === "JSXSpreadAttribute") return "...${" + back(src, n.argument) + "}";
  if (n.type === "JSXAttribute")
    return n.value && n.value.type === "JSXExpressionContainer"
      ? src.slice(n.start, n.value.start) + inside(src, n.value)
      : src.slice(n.start, n.end);
  if (n.type === "JSXFragment") {
    let out = "",
      at = n.openingFragment.end;
    for (const k of n.children) {
      out += inside(src, k);
      at = k.end;
    }
    return out;
  }
  const o = n.openingElement;
  let out = "<" + tagOf(src, o.name),
    at = o.name.end;
  for (const a of o.attributes) {
    out += src.slice(at, a.start) + inside(src, a);
    at = a.end;
  }
  out += src.slice(at, o.end);
  for (const k of n.children) out += inside(src, k);
  if (n.closingElement)
    out += /^[A-Z]|\./.test(src.slice(n.closingElement.name.start, n.closingElement.name.end))
      ? "<//>"
      : src.slice(n.closingElement.start, n.closingElement.end);
  return out;
}

// What the code means: templates as calls, texts side by side joined, printed one way.
function meaning(src) {
  const { ast } = babel.transformSync(src, {
    ast: true,
    code: false,
    configFile: false,
    babelrc: false,
    plugins: [["babel-plugin-htm", { tag: "html", pragma: "h" }]],
    sourceType: "module",
  });
  // A line break inside of a text is a space, for a browser as well.
  babel.traverse(ast, {
    CallExpression(p) {
      if (p.node.callee.name !== "h") return;
      for (const c of p.node.arguments.slice(2))
        if (c.type === "StringLiteral") c.value = c.value.replace(/\s*\n\s*/g, " ");
    },
  });
  const str = (n) => n && n.type === "StringLiteral";
  babel.traverse(ast, {
    CallExpression: {
      exit(p) {
        if (p.node.callee.name !== "h") return;
        const a = p.node.arguments,
          out = a.slice(0, 2);
        let glue = false;
        for (const c of a.slice(2)) {
          if (str(c) && glue) {
            out[out.length - 1] = babel.types.stringLiteral(out.at(-1).value + c.value);
          } else out.push(str(c) ? babel.types.stringLiteral(c.value) : c);
          glue = str(c);
        }
        p.node.arguments = out;
      },
    },
    ArrayExpression: {
      exit(p) {
        /* several roots */ const e = p.node.elements;
        if (!e.some((x) => x && x.type === "CallExpression")) return;
        const out = [];
        for (const c of e) {
          if (str(c) && str(out.at(-1))) out[out.length - 1] = babel.types.stringLiteral(out.at(-1).value + c.value);
          else out.push(c);
        }
        p.node.elements = out;
      },
    },
  });
  babel.traverse(ast, {
    enter(p) {
      p.node.extra = undefined;
      p.node.leadingComments = p.node.trailingComments = p.node.innerComments = null;
    },
  });
  return generate(ast, { compact: true, comments: false, jsescOption: { minimal: true } }).code;
}
async function formatted(src) {
  const whole = toJsx(src, parse(src, { sourceType: "module" }).program);
  const nice = await prettier.format(whole, { parser: "babel", printWidth: 120, quoteProps: "preserve" });
  const out = back(nice, parse(nice, { sourceType: "module", plugins: ["jsx"] }).program);
  return out.endsWith("\n") ? out : out + "\n";
}

async function main(args) {
  const check = args[0] === "--check";
  for (const file of check ? args.slice(1) : args) {
    const src = fs.readFileSync(file, "utf8"),
      out = await formatted(src);
    if (meaning(src) !== meaning(out))
      throw new Error(`${file}: formatting it would change what it does, so it was left alone`);
    if (out === src) continue;
    console.log(check ? `${file}: not formatted, run npm run format` : `${file}: formatted`);
    if (check) process.exitCode = 1;
    else fs.writeFileSync(file, out);
  }
}
main(process.argv.slice(2)).catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
