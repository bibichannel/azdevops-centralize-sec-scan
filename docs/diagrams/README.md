# Diagrams

The README shows these diagrams as SVG files, so they look the same on GitHub and Azure Repos. Each `.svg` is rendered from the `.mmd` file with the same name by [beautiful-mermaid](https://www.npmjs.com/package/beautiful-mermaid) (through the pretty-mermaid skill), with the `github-light` theme.

To change a diagram, edit its `.mmd` file and render it again. From the pretty-mermaid skill folder (run `npm install` there once):

```bash
for f in /path/to/repo/docs/diagrams/*.mmd; do node scripts/render.mjs -i "$f" -o "${f%.mmd}.svg" --theme github-light; done
```

Commit the `.mmd` and the `.svg` together.

Conventions:

- Nodes that belong together sit in a `subgraph` named after the repository and owner.
- Colours come from the `classDef` lines at the end of each file: `sec` (blue) for Security-owned parts, `app` (green) for parts the app team owns, `stop` (red) for blocked outcomes, `plain` for neutral boxes.
- Blocked outcomes use the hexagon shape `{{...}}` and stored data uses the cylinder `[(...)]`, so the meaning does not rest on colour alone.
- Each node has a short title and one or two short lines, separated with `<br/>`. The renderer ignores `<b>` and Markdown bold.
