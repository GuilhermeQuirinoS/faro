@ECHO OFF
REM Minimal Sphinx build helper for FARO docs (Windows).
pushd %~dp0

set SPHINXBUILD=python -m sphinx
set SOURCEDIR=.
set BUILDDIR=_build

if "%1" == "" goto help
if "%1" == "html" (
	%SPHINXBUILD% -b html "%SOURCEDIR%" "%BUILDDIR%\html"
	goto end
)
if "%1" == "clean" (
	rmdir /S /Q "%BUILDDIR%" 2>NUL
	goto end
)

:help
echo make html   - build the HTML documentation into _build\html
echo make clean  - remove the build output

:end
popd
