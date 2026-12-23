"""Find out what is already running on a router, read-only, and compare it with NetBox.

  detect    BIRD 2, BIRD 3 or FRR, from processes, sockets and versions
  collect   everything about the BGP sessions there and how they are carried
  compare   that against NetBox, with a readable report, JSON and an adoption plan
  apply     write the approved plan entries to NetBox (never to the router)
  guard     used by the BIRD deploy: would this deploy drop a hand-made session?

detect, collect and guard run on the router. They only use the commands listed in
runner.py and only read files. compare and apply run on the Ansible controller.
See docs/DISCOVERY.md.
"""

SCHEMA = "bgp_auto/router-discovery"
SCHEMA_VERSION = 1
PLAN_SCHEMA = "bgp_auto/adoption-plan"
PLAN_VERSION = 1
