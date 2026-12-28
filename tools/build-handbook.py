#!/usr/bin/env python3
"""Collect the built handbook pages and diagrams into one offline HTML file."""

import argparse
import base64
import html
from pathlib import Path
import re


def build(site):
    overview = (site / "docs/index.html").read_text(encoding="utf-8")
    nav = overview.split('<nav class="docs-nav"', 1)[1].split("</nav>", 1)[0]
    links = re.findall(r'<a href="([^"]+)"[^>]*>(.*?)</a>', nav)
    if not links:
        raise ValueError("No handbook links found in docs-nav")
    base = links[0][0].removesuffix("docs/")
    chapters = {url: "guide-" + (url.removeprefix(base + "docs/").strip("/") or "home")
                for url, _ in links}
    css = (site / "assets/css/style.css").read_text(encoding="utf-8")
    toc = "".join(f'<a href="#{chapters[url]}">{label}</a>' for url, label in links)

    def diagram(match):
        stem = match[1]
        folder = site / "assets/diagrams"
        svg = base64.b64encode((folder / (stem + ".svg")).read_bytes()).decode()
        source = html.escape((folder / (stem + ".mmd")).read_text(encoding="utf-8"))
        return (f'<figure class="figure flow" data-diagram="{stem}"><img src="data:image/svg+xml;base64,{svg}" '
                f'alt="{match[2]}"><figcaption>{match[3]}</figcaption>'
                f'<details><summary>Mermaid source</summary><pre>{source}</pre></details></figure>')

    articles = []
    for url, _ in links:
        prefix = chapters[url]
        page = (site / url.removeprefix(base) / "index.html").read_text(encoding="utf-8")
        body = page.split('<article class="docs-content">', 1)[1].split("</article>", 1)[0]
        body = re.sub(r'<figure class="figure flow">\s*<a href="[^"]*/([\w-]+)\.svg">'
                      r'<img [^>]*alt="([^"]*)"[^>]*></a>\s*<figcaption>(.*?) '
                      r'<a [^>]*>Mermaid source</a></figcaption>\s*</figure>', diagram, body)
        body = body.replace(' id="', f' id="{prefix}-')
        for target, anchor in chapters.items():
            body = body.replace(f'href="{target}"', f'href="#{anchor}"')
            body = body.replace(f'href="{target}#', f'href="#{anchor}-')
        if re.search(r'(?:src|href)="/', body):
            raise ValueError(f"Unresolved local reference in {url}")
        articles.append(f'<article id="{prefix}">{body}<a href="#contents">Back to contents</a></article>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Axiom Suite handbook</title>
<style>{css}
html{{scroll-padding-top:16px}}
.docs-nav{{top:16px;max-height:calc(100vh - 32px)}}
article+article{{border-top:1px solid var(--line);margin-top:42px;padding-top:32px}}
summary{{color:var(--orange);cursor:pointer}}
@media(max-width:980px){{.docs-nav{{display:grid;position:static;max-height:none}}}}
@media print{{.docs-nav,details,article>a{{display:none}}article+article{{break-before:page}}
.docs-layout{{display:block}}tr,figure{{break-inside:avoid}}}}
</style></head><body><div class="wrap docs-layout">
<nav class="docs-nav" id="contents" aria-label="Handbook">
<p class="docs-nav-title">Contents</p>{toc}</nav>
<main class="docs-content">{''.join(articles)}</main></div></body></html>
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, default=Path("_site"))
    parser.add_argument("--output", type=Path, default=Path("dist/axiom-handbook.html"))
    args = parser.parse_args()
    content = build(args.site)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(f"Wrote {args.output}")
