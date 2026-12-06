# Diagrams

The README shows these diagrams as SVG files, so they look the same on GitHub and Azure Repos. Each `.svg` is rendered from the `.mmd` file with the same name, using the colours and font in `mermaid-config.json`.

To change a diagram, edit its `.mmd` file and render it again with [mermaid-cli](https://github.com/mermaid-js/mermaid-cli):

```bash
cd docs/diagrams
for f in *.mmd; do npx -y @mermaid-js/mermaid-cli -c mermaid-config.json -b white -i "$f" -o "${f%.mmd}.svg"; done
```

Commit the `.mmd` and the `.svg` together. Node colours come from the `classDef` lines at the end of each file: `sec` for Security-owned parts, `app` for parts the app team owns, `stop` for blocked outcomes.
