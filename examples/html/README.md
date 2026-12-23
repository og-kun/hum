# Hum HTML surface example

A declarative rendering of a `.hum` manifest: custom-element
markup (`<hum-machine>`, `<hum-tool>`, `<hum-param>`) plus a
static documentation page. This is **not a client** — it calls no
tools, opens no connections, and grants no authority. Rendering a
manifest is documentation; `.san` writes still need owner
approval on the receiving machine.

| File              | What it is                                      |
| ----------------- | ----------------------------------------------- |
| `index.html`      | Generated static docs page — do not edit by hand |
| `components.html` | Generated custom-element fragment — do not edit  |

The sample manifest is shared with the TypeScript example:
`examples/typescript/sample.hum` (read, write (`.san`), and channel
(`.chan`) tools). See `docs/HTML.md` for the surface contract.

## Regenerate

From the repository root:

```sh
python3 -m hum_codegen examples/typescript/sample.hum \
  --lang html \
  --client SampleClient \
  -o examples/html/index.html
python3 -m hum_codegen examples/typescript/sample.hum \
  --lang html-fragment \
  --client SampleClient \
  -o examples/html/components.html
```

Generation is deterministic, so regenerating and diffing is a
drift check. Every manifest string (client name, tool/parameter
names, types, docs, defaults) is escaped for its attribute or
text context, so a hostile manifest cannot inject markup or
script into the page — the negative tests in `test_hum_v26.py`
pin that. The page's one script is fixed text with no manifest
data: it defines the three elements (progressive enhancement, a
`data-enhanced` attribute) and never touches `innerHTML`. The
markup is complete and readable with JavaScript disabled.

Embed `components.html` in a host page to render a manifest
inside your own documentation; define the elements yourself or
reuse the static script from `hum_codegen.generate_html_script()`.
