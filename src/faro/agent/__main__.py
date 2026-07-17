"""Allow ``python -m faro.agent`` to launch the CLI."""

from faro.agent.run import main as _main
import sys

sys.exit(_main())
