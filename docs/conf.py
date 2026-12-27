# Configuration file for the Sphinx documentation builder.
#
# https://www.sphinx-doc.org/en/master/usage/configuration.html

import datetime
import os
import re

from coinlattice import __version__

project = "coinlattice"
author = "Meheret Tesfaye Batu"
copyright = f"2026-{datetime.datetime.now().year}, {author}"
release = __version__
version = __version__

root_doc = "toctree"
extensions = [
    "sphinx.ext.autodoc"
]
exclude_patterns = ["_build"]

html_theme = "alabaster"
html_title = f"coinlattice {release}"
html_static_path = ["static"]
html_css_files = ["css/coinlattice.css"]

autodoc_member_order = "bysource"
autodoc_typehints = "description"


# The Changelog page is generated from CHANGELOG.md at build time, so the
# project keeps a single changelog.

def _inline(text: str) -> str:
    """Convert inline Markdown (code and links) into reStructuredText."""
    text = re.sub(r"`([^`]+)`", r"``\1``", text)
    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"`\1 <\2>`__", text)


def _changelog() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "CHANGELOG.md"), encoding="utf-8") as markdown:
        lines = markdown.read().splitlines()
    rst = ["=========", "Changelog", "=========", ""]
    for line in lines[1:]:
        release = re.match(r"## \[([^\]]+)\]\(([^)]+)\)(?: \((\d{4}-\d{2}-\d{2})\))?$", line)
        if release:
            name, url, date = release.groups()
            title = "`%s <%s>`__" % (name, url) + (" -- %s" % date if date else "")
            rst += [title, "-" * len(title)]
        elif re.match(r"\*\*[^*]+\*\*$", line):
            rst.append(".. rubric:: %s" % line.strip("*").rstrip(":"))
        else:
            rst.append(_inline(line))
    return "\n".join(rst) + "\n"


with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "changelog.rst"), "w", encoding="utf-8") as _rst:
    _rst.write(_changelog())
