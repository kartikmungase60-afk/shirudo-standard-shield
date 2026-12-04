#!/usr/bin/env python3
"""Install and verify the Shirudo XDP/TC pair while retaining the previous generation."""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack

XDP = "xdp_ddos_shield"
TC = "tc_egress_track"
BUNDLE = Path(__file__).resolve().parent
LOCK_FD = None
FILES = ("Makefile", "activate-shield.py", "avelix-shield-agent.py", "install-deps.sh",
         "install.sh", "seed-bpf-maps.py", "xdp_ddos.bpf.c", "xdp_ddos.h")


def run(*args, capture=False, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          pass_fds=() if LOCK_FD is None else (LOCK_FD,), **kwargs).stdout


def write_json(path, data):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as stream:
        json.dump(data, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)


def release(directory):
    digest = hashlib.sha256()
    for name in sorted(FILES):
        digest.update(name.encode() + b"\0")
        digest.update((directory / name).read_bytes())
    version = re.search(r'^SHIELD_BUNDLE_SEMVER = "([^"]+)"', (directory / "avelix-shield-agent.py").read_text(), re.M)
    return version[1] + "-" + digest.hexdigest()[:8]


def exchange(a, b):
    # Keep the canonical map path valid for readers across the commit.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(a), -100, os.fsencode(b), 2):
        raise OSError(ctypes.get_errno(), "atomic BPF pin directory exchange failed")


class Activation:
    def __init__(self, iface, pins, state):
        self.iface = iface
        self.pins = pins
        self.stage = pins.with_name(pins.name + "_candidate")
        self.state = state
        self.pending = state / "activation-pending.json"
        self.active = state / "active-hooks.json"
        self.bpf = os.environ.get("BPFTOOL") or runpy.run_path(str(BUNDLE / "seed-bpf-maps.py"))["find_bpftool"]()
        if not self.bpf:
            raise RuntimeError("bpftool is unavailable")

    def pinned(self, directory, name):
        pin = directory / name
        if not pin.exists():
            return 0
        result = json.loads(run(self.bpf, "-j", "prog", "show", "pinned", pin, capture=True))
        return (result[0] if isinstance(result, list) else result)["id"]

    def network(self):
        listing = json.loads(run(self.bpf, "-j", "net", "show", "dev", self.iface, capture=True))
        rows = (listing[0] if isinstance(listing, list) else listing)["xdp"]
        if len(rows) > 1:
            raise RuntimeError("ambiguous XDP attachment")
        xdp = rows[0] if rows else {}
        filters = json.loads(run("tc", "-j", "filter", "show", "dev", self.iface, "egress", capture=True))
        return xdp, filters

    @staticmethod
    def filter_id(row):
        opts = row.get("options", {})
        return opts.get("prog", {}).get("id", opts.get("id", 0))

    def observe(self):
        xdp, filters = self.network()
        xid = xdp.get("id", 0)
        if xid and xid != self.pinned(self.pins, XDP):
            raise RuntimeError("active XDP differs from the managed pin")
        pinned_tc = self.pinned(self.pins, TC)
        matches = [r for r in filters if pinned_tc and self.filter_id(r) == pinned_tc]
        if len(matches) > 1:
            raise RuntimeError("ambiguous TC filter slot")
        if matches:
            row = matches[0]
            if row.get("chain", 0) or row.get("protocol") != "all" or row["kind"] != "bpf":
                raise RuntimeError("unsupported existing TC slot")
            pref, handle = row["pref"], row["options"]["handle"]
        else:
            if any(r.get("options", {}).get("bpf_name", "").startswith(TC) for r in filters):
                raise RuntimeError("active Shirudo TC filter differs from its pin")
            occupied = {r["pref"] for r in filters}
            pref = next(p for p in range(49152, 0, -1) if p not in occupied)
            handle = "1"
        return {"xdp": xid, "tc": pinned_tc if matches else 0, "mode": xdp.get("mode", "driver"),
                "pref": pref, "handle": handle}

    def actual(self, slot):
        xdp, filters = self.network()
        ids = [self.filter_id(r) for r in filters if r.get("pref") == slot["pref"]
               and r.get("chain", 0) == 0 and r.get("options", {}).get("handle") is not None
               and int(str(r["options"]["handle"]), 0) == int(str(slot["handle"]), 0)]
        return {"xdp": xdp.get("id", 0), "tc": ids[0] if ids else 0}

    def verify(self, expected):
        actual = self.actual(expected)
        if any(actual[k] != expected[k] for k in actual):
            raise RuntimeError(f"hook verification failed: expected XDP {expected['xdp']} TC {expected['tc']}, observed {actual}")

    def set_xdp(self, mode, pin):
        flag = {"driver": "xdpdrv", "generic": "xdpgeneric", "offload": "xdpoffload"}[mode]
        args = ["pinned", pin] if pin else ["off"]
        run("ip", "-force", "link", "set", "dev", self.iface, flag, *args)

    def set_tc(self, slot, pin):
        args = ["tc", "filter", "replace" if pin else "del", "dev", self.iface, "egress",
                "protocol", "all", "pref", slot["pref"], "handle", slot["handle"], "bpf"]
        if pin:
            args.extend(["da", "pinned", pin])
        run(*args)

    def recover(self):
        if not self.pending.exists():
            return
        txn = json.loads(self.pending.read_text())
        if txn["iface"] != self.iface:
            raise RuntimeError("unfinished activation belongs to another interface")
        if txn["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
            # BPF pins and attachments do not survive reboot.
            self.pending.unlink()
            return
        old, new = txn["old"], txn["new"]
        if self.active.exists() and json.loads(self.active.read_text()) == new:
            self.verify(new)
        else:
            if self.pinned(self.pins, XDP) == new["xdp"]:
                exchange(self.pins, self.stage)
            actual = self.actual(old)
            for name, key in ((TC, "tc"), (XDP, "xdp")):
                if actual[key] == old[key]:
                    continue
                if actual[key] != new[key]:
                    raise RuntimeError(f"rollback stopped: unexpected {key} ID {actual[key]}")
                pin = self.pins / name if old[key] else None
                if key == "tc":
                    self.set_tc(old, pin)
                else:
                    self.set_xdp(old["mode"], pin)
            self.verify(old)
            print("Restored previous hooks:", self.actual(old), flush=True)
        self.pending.unlink()
        shutil.rmtree(self.stage)

    def check(self):
        if self.pending.exists():
            raise RuntimeError("activation incomplete")
        if not self.active.exists():
            raise RuntimeError("no verified release has been installed")
        record = json.loads(self.active.read_text())
        if record["iface"] != self.iface or record["release"] != release(BUNDLE):
            raise RuntimeError("installed release differs from requested release")
        self.verify(record)
        if any(self.pinned(self.pins, name) != record[key] for key, name in (("tc", TC), ("xdp", XDP))):
            raise RuntimeError("canonical pins differ from installed programs")
        return record

    def install(self):
        self.recover()
        before = self.observe()
        self.pins.mkdir(exist_ok=True)
        if self.stage.exists():
            shutil.rmtree(self.stage)  # Only an uncommitted, pre-switch generation.
        self.stage.mkdir()
        with tempfile.TemporaryDirectory(prefix="shirudo-build-") as tmp:
            build = Path(tmp)
            for name in FILES:
                shutil.copy2(BUNDLE / name, build / name)
            version = release(build)
            run("make", "xdp_ddos.bpf.o", cwd=build)
            args = [self.bpf, "prog", "loadall", build / "xdp_ddos.bpf.o", self.stage]
            # These runtime maps keep the same ABI in legacy and current Shirudo.
            # bpftool rejects an incompatible reuse before either hook changes.
            for name in ("blacklist_v4", "udp_flows_v4", "stats"):
                if (self.pins / name).exists():
                    args.extend(["map", "name", name, "pinned", self.pins / name])
            run(*args, "pinmaps", self.stage)
            for name in (XDP, TC, "allowed_ports", "allow_v4", "cfg_map"):
                if not (self.stage / name).exists():
                    raise RuntimeError(f"candidate is missing {name}")
            seed_args = [sys.executable, build / "seed-bpf-maps.py", "--stage"]
            if os.environ.get("AVELIX_BOOTSTRAP_POLICY") == "1":
                seed_args.append("--bootstrap")
            run(*seed_args,
                env={**os.environ, "PIN_DIR": str(self.stage)})
            shutil.copyfile(build / "xdp_ddos.bpf.o", BUNDLE / ".verified-object-next")
            if release(BUNDLE) != version:
                raise RuntimeError("bundle changed during compilation")
        after = dict(before, xdp=self.pinned(self.stage, XDP), tc=self.pinned(self.stage, TC),
                     iface=self.iface, release=version)
        qdiscs = json.loads(run("tc", "-j", "qdisc", "show", "dev", self.iface, capture=True))
        if not any(q["kind"] == "clsact" for q in qdiscs):
            run("tc", "qdisc", "add", "dev", self.iface, "clsact")
        self.verify(before)
        txn = {"iface": self.iface, "old": before, "new": after,
               "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
        write_json(self.pending, txn)
        # A separate session acquires the same lock after exit, including SIGKILL.
        with (self.state / "activation-recovery.log").open("a") as log:
            subprocess.Popen([sys.executable, __file__, "recover", self.iface, "--pins", str(self.pins),
                          "--state", str(self.state)], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            try:
                self.set_xdp(after["mode"], self.stage / XDP)
            except subprocess.CalledProcessError:
                if before["xdp"] or after["mode"] != "driver":
                    raise
                after["mode"] = "generic"
                write_json(self.pending, txn)
                self.set_xdp("generic", self.stage / XDP)
            self.set_tc(after, self.stage / TC)
            self.verify(after)
            exchange(self.pins, self.stage)
            self.verify(after)
            os.replace(BUNDLE / ".verified-object-next", BUNDLE / "xdp_ddos.bpf.o")
            write_json(self.active, after)
            self.recover()  # Finalize the committed transaction.
            print("Verified installed release", version, self.actual(after))
        except BaseException:
            self.recover()
            raise


def main():
    global LOCK_FD
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["install", "repair", "check", "recover"])
    parser.add_argument("iface")
    parser.add_argument("--pins", type=Path, default=Path(os.getenv("PIN_DIR", "/sys/fs/bpf/shirudo")))
    parser.add_argument("--state", type=Path, default=Path(os.getenv("AVELIX_STATE_DIR", "/var/lib/avelix")))
    args = parser.parse_args()
    app = Activation(args.iface, args.pins, args.state)
    if args.action == "check":
        print(json.dumps(app.check()))
        return
    args.state.mkdir(parents=True, exist_ok=True)
    # The full installer holds the release lock until the matching agent is running.
    # Direct callers (make/agent recovery) serialize with that publication too.
    with ExitStack() as resources:
        if args.action in ("install", "repair") and os.getenv("AVELIX_RELEASE_LOCKED") != "1":
            release_lock = resources.enter_context((args.state / "installation.lock").open("a"))
            fcntl.flock(release_lock.fileno(), fcntl.LOCK_EX)
        lock = resources.enter_context((args.state / "activation.lock").open("a"))
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        LOCK_FD = lock.fileno()
        if args.action == "recover":
            app.recover()
            return
        try:
            if args.action == "repair":
                app.recover()
                try:
                    record = app.check()
                except (RuntimeError, FileNotFoundError):
                    record = None
                if record:
                    print("Verified existing release", record["release"])
                    return
            app.install()
        except Exception as error:
            # Report kernel observations even if a failed update rolled back to a healthy pair.
            metrics = {"activationError": str(error)}
            try:
                xdp, filters = app.network()
                xid, tid = app.pinned(app.pins, XDP), app.pinned(app.pins, TC)
                metrics.update(xdpAttached=bool(xid and xid == xdp.get("id")),
                               tcAttached=bool(tid and any(app.filter_id(r) == tid for r in filters)))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as probe_error:
                metrics["probeError"] = str(probe_error)
            print("AVELIX_AI_METRICS:" + json.dumps(metrics), flush=True)
            raise
        finally:
            if not app.pending.exists() and app.stage.exists():
                shutil.rmtree(app.stage)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Shield activation failed: {error}", file=sys.stderr)
        sys.exit(1)
