# Minimal Sphinx Makefile for FARO docs.
SPHINXBUILD ?= python -m sphinx
SOURCEDIR   = .
BUILDDIR    = _build

.PHONY: help html clean
help:
	@echo "make html   - build the HTML documentation into _build/html"
	@echo "make clean  - remove the build output"

html:
	$(SPHINXBUILD) -b html "$(SOURCEDIR)" "$(BUILDDIR)/html"

clean:
	rm -rf "$(BUILDDIR)"
