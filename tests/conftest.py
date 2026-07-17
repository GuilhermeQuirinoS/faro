"""Shared test configuration.

Disable the API's startup bootstrap so that constructing a ``TestClient(app)``
never hashes the 1.18 GB CSV or mutates the real multi-case workspace.
"""

import os

os.environ.setdefault("FARO_NO_BOOTSTRAP", "1")
