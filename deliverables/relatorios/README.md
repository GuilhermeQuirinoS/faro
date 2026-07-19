# Formal Forensic Deliverables (LaTeX → PDF)

Robust, formatted versions of the challenge's written deliverables. These complement the app-generated
Markdown/HTML reports in `reports/` (which are informal): here the same findings are laid out formally with
tables, TikZ diagrams and referenced standards, ready to export to PDF.

| Folder | Document | Challenge task | Audience |
|---|---|---|---|
| `01_forensic_strategy/` | **Forensic Strategy of the Case** — initial hypotheses, preservation & analysis methodology, tools & processes | Task 1 | Technical / reviewers |
| `02_executive_summary/` | **Executive Summary** (1 page) | Task 4a | Leadership & Legal |
| `03_technical_report/` | **Technical Forensic Report** — hypotheses tested, timeline, methodology, findings, conclusions, recommendations | Task 4b | Technical / DFIR / Legal |

Each `.tex` is **self-contained** (inline preamble, no shared files, no external images — diagrams are
drawn in TikZ), so any folder compiles on its own.

## How to build the PDFs

No LaTeX toolchain is required on this machine — pick either route:

### Option A — Overleaf (zero install, recommended)
1. Create a new blank project on <https://www.overleaf.com>.
2. Upload the single `.tex` file (or drag the folder in).
3. Ensure the compiler is **pdfLaTeX** (Menu → Compiler). Compile — it runs the two passes needed for the
   table of contents and cross-references automatically.

### Option B — Local LaTeX (TeX Live / MiKTeX)
```bash
cd 03_technical_report            # or 01_forensic_strategy / 02_executive_summary
latexmk -pdf technical_report.tex # runs pdfLaTeX the right number of times
# or, without latexmk:
pdflatex technical_report.tex && pdflatex technical_report.tex
```

## Requirements
- **Engine:** pdfLaTeX (TeX Live 2018+ or MiKTeX; Overleaf works out of the box).
- **Packages** (all standard, bundled with full TeX Live / Overleaf): `geometry`, `booktabs`, `tabularx`,
  `array`, `longtable`, `xcolor`, `colortbl`, `titlesec`, `fancyhdr`, `enumitem`, `tikz`
  (`positioning`, `arrows.meta`, `shapes.geometric`, `fit`, `backgrounds`, `calc`), `hyperref`, `lmodern`.

## Notes
- All quantitative values match the deterministic ground truth (blast radius 10,199 / 10,233 = 99.7%;
  Cluster A = 5 US IPs / 61,961 req / 4 compromised tokens; Cluster B = Argentine /24 / 14,698 req /
  `TEST-ID-*`). They are reproducible from the raw CSV via `faro.pipeline.run_pipeline()` (ADR-000).
- These documents are a **technical-challenge submission** (author: Guilherme Quirino); they intentionally
  carry no official Mercado Livre branding or letterhead.
