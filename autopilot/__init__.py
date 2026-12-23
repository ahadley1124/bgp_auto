"""bgp_auto autopilot: back up NetBox, plan a cleanup, restore, and create what is new. See docs/AUTOPILOT.md."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Stop(Exception):
    """A clear reason to stop. Shown to the user without a traceback."""
