# The .hum HTML surface

The HTML target (v2.6) is a **manifest-rendering /
web-component layer**, not a client. It turns a `.hum` manifest —
data — into declarative custom-element markup and a static
documentation page. It calls no tools, opens no connections, and
grants no authority: rendering a manifest that declares a `.san`
write does not approve anything. Approval stays where the
constitutional spine puts it, on the receiving machine, under
its own harness layers.

## The three pieces

```python
from hum import parse_manifest
from hum_codegen import (
    generate_html, generate_html_components, generate_html_script)

tools = parse_manifest(open("tools.hum").read())
page = generate_html(tools, client_name="SampleClient")       # full page
fragment = generate_html_components(tools,
                                    client_name="SampleClient")
script = generate_html_script()  # static element definitions
```

Or from the CLI: `--lang html` for the page, `--lang
html-fragment` for the fragment. A checked-in example lives in
`examples/html/` (`index.html` + `components.html`, both
drift-checked against `examples/typescript/sample.hum`).

### The fragment

```html
<hum-machine name="SampleClient">
  <hum-tool name="fetch_url" register=".kun" effect="read"
            returns="string">
    <p class="hum-tool-doc">fetch a page</p>
    <hum-param name="url" type="string" required>url: string (required)</hum-param>
    ...
  </hum-tool>
  <hum-tool name="subscribe_feed" register=".chan"
            effect="channel" returns="object" data-channel="true">
    ...
  </hum-tool>
</hum-machine>
```

- `<hum-machine name="...">` wraps the whole manifest.
- `<hum-tool>` carries the wire name, register, and effect
  exactly as declared, the declared return type, and
  `data-channel="true"` for channel tools (effect `channel` or
  register `.chan`, derived once in the IR). The tool doc, when
  present, is a `<p class="hum-tool-doc">`.
- `<hum-param>` carries the wire name and declared type, a
  boolean `required` attribute when required, and
  `data-default` (JSON) when the manifest declares a default.
  Its text content repeats `name: type (required|optional)` so
  the fragment reads correctly with no CSS and no JavaScript.

The fragment contains no script. Embed it in a host page and
style the elements, or define them (below).

### The static page

`generate_html` wraps the fragment in a complete, self-contained
documentation page: doctype, charset/viewport meta, escaped
title/heading, a fixed style block, a short register explainer,
the fragment, and the element-definition script. No external
resources. It is documentation rendering only — the page says so,
and there is no code path from the page to a tool call.

### The element definitions

`generate_html_script()` returns a fixed `<script>` block that
defines `hum-machine`, `hum-tool`, and `hum-param` as
`HTMLElement` subclasses whose only behaviour is setting
`data-enhanced="true"` on connection (a hook for host CSS).
It is **static text with no manifest interpolation**, contains
no `innerHTML`, `eval`, or network access, and guards against
double definition. The markup is complete without it; the script
is progressive enhancement, never a requirement. A host page
with a strict CSP can omit it or serve the same definitions
from its own bundle.

## Escaping contract (the security part)

A manifest is untrusted data until the owner says otherwise, so
every manifest string is escaped for the exact context it lands
in:

- Attribute values (client/tool/parameter names, register,
  effect, types, defaults): HTML-escaped with quotes
  (`&`, `<`, `>`, `"`, `'`), so a name like
  `x" onmouseover="alert(1)` stays inert attribute text.
- Text content (title, heading, tool docs, parameter labels):
  HTML-escaped the same way, so a doc containing
  `</hum-tool><script>alert(1)</script>` renders as visible
  text, never as markup.
- The script and style blocks contain no manifest data at all,
  so there is no script/style context for a manifest string to
  break out of. In particular, manifest text is never placed
  inside a JavaScript string, a CSS rule, a URL, or an event
  handler attribute.

The negative tests in `test_hum_v26.py` pin this with hostile
tool names, parameter names, types, docs, defaults, client
names, and titles, asserting the payloads appear only in escaped
form and the page contains exactly one `<script>` element (the
static definition block). Generation is deterministic (same IR,
byte-identical page), like every other target.

## What this surface is not

- **Not a runtime.** No envelope is built, signed, sealed, or
  sent. For a browser client that actually calls tools, use the
  TypeScript target over `sdk/typescript/hum.ts`.
- **Not an approval UI.** It renders declarations; it does not
  ask, grant, or record approval. Do not wire its elements to
  an approver and call the result owner-approved without the
  receiving machine's own harness layers.
- **Not conformance-executed.** The conformance runner lists
  `html` unavailable-with-reason: there is no codec or runtime
  to run vectors against, and pretending otherwise would inflate
  the pass count. Its verification is the escaping/drift/golden
  test suite.
