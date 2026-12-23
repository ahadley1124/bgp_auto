"""The narrow door to the repo's own playbooks: compare with the router, or deploy with their automatic rollback."""
import json
import os
import re
import signal
import subprocess
import tempfile

from . import ROOT
from .proxmox_vm.journal import write_json

HERE = os.path.dirname(os.path.abspath(__file__))


class DeployError(Exception):
    pass


class Deployer(object):
    """plan(raw, irr, policy) -> {state, changed, removes, resets, diff, error}; apply(raw, irr, policy) -> the FRR role's own verdict, or DeployError."""

    def __init__(self, cfg, say=print, timeout=2400):
        self.cfg, self.say, self.timeout = cfg, say, timeout

    def _run(self, playbook, raw, irr, policy, extra, args):
        node = self.cfg.site["node"]
        with tempfile.TemporaryDirectory(prefix="deploy-", dir=os.path.dirname(self.cfg.path("x"))) as tmp:      # 0700; holds passwords
            write_json(os.path.join(tmp, "netbox.json"), raw)
            write_json(os.path.join(tmp, "irr.json"), irr)
            variables = dict(self.cfg.sessions["ansible_vars"], bgp_policy=policy, bgp_limit=node, bgp_mesh=False,
                             netbox_model_fetch_script=os.path.join(HERE, "snapshot_fetch.py"),
                             netbox_model_irr_file=os.path.join(tmp, "irr.json"), netbox_model_work_dir=os.path.join(tmp, "work"), **extra(tmp))
            write_json(os.path.join(tmp, "vars.json"), variables)
            env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "SSH_AUTH_SOCK") if k in os.environ}
            env.update(ANSIBLE_CONFIG=os.path.join(ROOT, "ansible.cfg"), ANSIBLE_HOME=self.cfg.path("ansible", ""), ANSIBLE_LOCAL_TEMP=os.path.join(tmp, "a"),
                       ANSIBLE_NOCOLOR="1", ANSIBLE_RETRY_FILES_ENABLED="0", BGP_AUTOPILOT_SNAPSHOT=os.path.join(tmp, "netbox.json"))
            env.setdefault("LANG", "C.UTF-8")
            if self.cfg.sessions["local"]:
                env["BGP_AUTO_LOCAL_MACHINE"] = node
            for d in (os.environ.get("CREDENTIALS_DIRECTORY"), self.cfg.credentials_dir):
                if d and os.path.exists(os.path.join(d, "ssh-key")):
                    env["ANSIBLE_PRIVATE_KEY_FILE"] = os.path.join(d, "ssh-key")
                    break
            # Only localhost is in the inventory; the playbook adds the one router named in bgp_limit.
            cmd = ["ansible-playbook", "-i", "localhost,", os.path.join(ROOT, "playbooks", playbook), "-e", "@" + os.path.join(tmp, "vars.json")] + args
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=ROOT, start_new_session=True)
            except OSError as e:
                raise DeployError("cannot start ansible-playbook: %s" % e)
            try:
                out, _ = p.communicate(timeout=self.timeout)
            except BaseException as e:
                os.killpg(p.pid, signal.SIGTERM)
                p.wait()
                if isinstance(e, subprocess.TimeoutExpired):
                    raise DeployError("%s took longer than %d minutes and was stopped. The router undoes an unconfirmed change by itself" % (playbook, self.timeout // 60))
                raise
            out = out.decode("utf-8", "replace")
            with open(os.open(self.cfg.path("ansible-%s.log" % playbook.split(".")[0]), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(out)
            result = os.path.join(tmp, "result.json")
            got = None
            if os.path.exists(result):
                with open(result) as f:
                    got = json.load(f)
            return p.returncode, out, got

    def plan(self, raw, irr, policy):
        code, out, got = self._run("autopilot_plan.yml", raw, irr, policy, lambda tmp: {"autopilot_result": os.path.join(tmp, "result.json")}, ["--check"])
        if got is None:
            raise DeployError("could not compare with the router: %s" % reason(out))
        return got

    def apply(self, raw, irr, policy):
        code, out, got = self._run("autopilot_apply.yml", raw, irr, policy, lambda tmp: {"autopilot_result": os.path.join(tmp, "result.json")}, ["--tags", "frr"])
        if code:
            raise DeployError(reason(out))
        # The role watches sessions and routes, and decides whether the change stays. Nothing else counts as success.
        if not got or got.get("state") not in ("applied", "unchanged"):
            raise DeployError("the deploy ended without a healthy result from the router (%s)" % (got or {}).get("state", "none"))
        return got


def reason(out):
    """The part of an Ansible run that says what went wrong."""
    body, found = out.split("PLAY RECAP")[0], []
    for m in re.finditer(r"^(?:fatal|failed|ERROR!?|\[ERROR\])[^\n]*?(?:=> |$)", body, re.M):
        text = body[m.start():].splitlines()[0]
        if m.group(0).endswith("=> "):
            try:
                msg = json.JSONDecoder().raw_decode(body[m.end():])[0].get("msg")
                text = " ".join(map(str, msg)) if isinstance(msg, list) else str(msg or text)
            except ValueError:
                pass
        found.append(text)
    return (found[-1] if found else (out.strip().splitlines() or ["no output"])[-1])[:1500]
