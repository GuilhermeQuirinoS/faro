"""Sphinx configuration for the FARO official documentation.

Build:
    pip install -e ".[docs]"
    sphinx-build -b html docs docs/_build/html
"""

from __future__ import annotations

import os
import sys
from datetime import datetime

# Make the `faro` package importable so autodoc can read the docstrings.
sys.path.insert(0, os.path.abspath("../src"))

# -- Project information ------------------------------------------------------
project = "FARO"
author = "FARO Team"
copyright = f"{datetime.now():%Y}, {author}"
release = "0.1.0"

# -- General configuration ---------------------------------------------------
extensions = [
    "sphinx.ext.autodoc",       # pull docs from docstrings
    "sphinx.ext.autosummary",   # summary tables + recursive stubs
    "sphinx.ext.napoleon",      # Google-style docstrings (Args:/Returns:)
    "sphinx.ext.viewcode",      # [source] links
    "myst_parser",              # write docs in Markdown
    "sphinxcontrib.mermaid",    # render Mermaid diagrams
]

autosummary_generate = True
autodoc_typehints = "description"      # render type hints in the description
autodoc_member_order = "bysource"
autodoc_default_options = {
    "members": True,
    "show-inheritance": True,
}

napoleon_google_docstring = True
napoleon_numpy_docstring = False
napoleon_include_init_with_doc = False

myst_enable_extensions = ["colon_fence", "deflist", "fieldlist", "linkify"]
myst_heading_anchors = 3

source_suffix = {".md": "markdown", ".rst": "restructuredtext"}
templates_path = ["_templates"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

# -- HTML output -------------------------------------------------------------
html_theme = "furo"
html_title = "FARO — Forensic Analysis & Reproducible Observatory"
html_static_path = ["_static"]
