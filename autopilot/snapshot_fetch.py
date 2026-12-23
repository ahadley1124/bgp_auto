#!/usr/bin/env python3
"""Stands in for scripts/netbox_fetch.py: hands the playbooks exactly the data the autopilot has checked.

Without it the deploy would read NetBox again, and could pick up an edit nobody has looked at.
"""
import os
import sys

with open(os.environ["BGP_AUTOPILOT_SNAPSHOT"]) as f:
    sys.stdout.write(f.read())
