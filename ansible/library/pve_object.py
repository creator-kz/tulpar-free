#!/usr/bin/python3
# SPDX-License-Identifier: BUSL-1.1
# Copyright: Tulpar authors. Written for Tulpar: it runs pvesh as a program, no code of the platform in it.
"""Idempotent management of Proxmox VE API objects through ``pvesh``."""
from __future__ import annotations

DOCUMENTATION = r"""
module: pve_object
short_description: Create, update or delete a Proxmox VE API collection object via pvesh
description:
  - Reads the collection with C(pvesh get PATH), compares the desired I(params) with the
    current object and runs C(pvesh create), C(pvesh set) or C(pvesh delete) as needed.
  - Runs on a Proxmox VE node as root.
options:
  path: {description: API collection path, e.g. /cluster/sdn/zones, required: true, type: str}
  id_key: {description: Name of the id parameter used on create (zone, vnet, storage, realm, id...), required: true, type: str}
  id: {description: Value of the id parameter, required: true, type: str}
  object_id: {description: Id of the object in the collection if it differs from I(id) (SDN subnets), type: str}
  params: {description: Desired parameters. None removes the key on update., type: dict, default: {}}
  state: {choices: [present, absent], default: present, type: str}
  update_ignore: {description: Keys sent only on create (immutable such as type), type: list, elements: str, default: []}
  secret_keys: {description: Write-only keys (passwords, tokens) - sent on create, never compared, type: list, elements: str, default: []}
  update_secrets: {description: Also send secret_keys on update when something else changed or always if true, type: bool, default: false}
  repeat_keys: {description: List-valued keys passed as repeated flags instead of comma-joined, type: list, elements: str, default: []}
  update_always: {description: Keys sent with every update (APIs that require them on PUT, e.g. server and port of /cluster/metrics/server), type: list, elements: str, default: []}
  id_in_path: {description: Create with C(pvesh create PATH/ID) instead of C(--ID_KEY ID) (e.g. /cluster/metrics/server/{id}), type: bool, default: false}
  pvesh: {description: pvesh binary, type: str, default: pvesh}
"""

RETURN = r"""
object: {description: Object after the change (as returned by pvesh), type: dict}
action: {description: none, created, updated or deleted, type: str}
diff_keys: {description: Keys that differed, type: list}
"""

import json
import re

from ansible.module_utils.basic import AnsibleModule

_PROP_RE = re.compile(r"^[A-Za-z0-9_-]+=[^,]*(,[A-Za-z0-9_-]+=[^,]*)*$")


def to_cli(value, key, repeat_keys):
    """Convert a python value into one or more pvesh CLI argument strings."""
    if isinstance(value, bool):
        return ["1" if value else "0"]
    if isinstance(value, dict):
        return [",".join(f"{k}={to_cli(v, k, ())[0]}" for k, v in value.items() if v is not None)]
    if isinstance(value, (list, tuple)):
        items = [to_cli(v, key, ())[0] for v in value]
        return items if key in repeat_keys else [",".join(items)]
    return [str(value)]


def _norm_scalar(v):
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, dict):
        return ",".join(f"{k}={_norm_scalar(x)}" for k, x in sorted(v.items()) if x is not None)
    s = str(v).strip()
    if "://" not in s and _PROP_RE.match(s):
        return ",".join(sorted(s.split(",")))
    return s


def norm(v, as_list=False):
    """Normalize for comparison. Lists compare as sorted multisets."""
    if isinstance(v, (list, tuple)):
        return sorted(_norm_scalar(x) for x in v)
    if as_list and isinstance(v, str):
        if _PROP_RE.match(v.strip()) and "://" not in v:
            return [_norm_scalar(v)]
        return sorted(x.strip() for x in re.split(r"[,;\s]+", v) if x.strip())
    return _norm_scalar(v)


def same(desired, current):
    if isinstance(desired, (list, tuple)):
        return norm(desired) == norm(current, as_list=True)
    if isinstance(desired, dict) and isinstance(current, str):
        return _norm_scalar(desired) == _norm_scalar(current)
    return norm(desired) == norm(current)


class Pvesh:
    def __init__(self, module, binary):
        self.m = module
        self.bin = module.get_bin_path(binary, required=True)

    def run(self, verb, path, args=()):
        cmd = [self.bin, verb, path] + list(args)
        if verb == "get":
            cmd += ["--output-format", "json"]
        rc, out, err = self.m.run_command(cmd)
        return rc, out, err

    def get_collection(self, path):
        rc, out, err = self.run("get", path)
        if rc != 0:
            self.m.fail_json(msg=f"pvesh get {path} failed: {err.strip() or out.strip()}")
        try:
            data = json.loads(out or "[]")
        except json.JSONDecodeError:
            self.m.fail_json(msg=f"pvesh get {path}: invalid JSON")
        return data if isinstance(data, list) else []

    def get_object(self, path):
        rc, out, _err = self.run("get", path)
        if rc != 0:
            return None
        try:
            data = json.loads(out or "{}")
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None


def main():
    module = AnsibleModule(
        argument_spec={
            "path": {"type": "str", "required": True},
            "id_key": {"type": "str", "required": True},
            "id": {"type": "str", "required": True},
            "object_id": {"type": "str"},
            "params": {"type": "dict", "default": {}},
            "state": {"type": "str", "default": "present", "choices": ["present", "absent"]},
            "update_ignore": {"type": "list", "elements": "str", "default": []},
            "secret_keys": {"type": "list", "elements": "str", "default": [], "no_log": False},
            "update_secrets": {"type": "bool", "default": False},
            "repeat_keys": {"type": "list", "elements": "str", "default": []},
            "update_always": {"type": "list", "elements": "str", "default": []},
            "id_in_path": {"type": "bool", "default": False},
            "pvesh": {"type": "str", "default": "pvesh"},
        },
        supports_check_mode=True,
    )
    p = module.params
    path = p["path"].rstrip("/")
    obj_id = p["object_id"] or p["id"]
    params = dict(p["params"] or {})
    secret_keys = set(p["secret_keys"])
    repeat = set(p["repeat_keys"])
    # never let secret values reach Ansible output
    for k in secret_keys:
        if params.get(k) is not None:
            module.no_log_values.add(str(params[k]))
    pv = Pvesh(module, p["pvesh"])

    current = None
    for item in pv.get_collection(path):
        if isinstance(item, dict) and str(item.get(p["id_key"], item.get("id", ""))) == obj_id:
            current = item
            break
    if current is not None:
        # list entries may omit properties (ids only, or no comment/description): merge details
        detail = pv.get_object(f"{path}/{obj_id}")
        if detail:
            current = {**current, **detail}

    if p["state"] == "absent":
        if current is None:
            module.exit_json(changed=False, action="none", object={})
        if not module.check_mode:
            rc, out, err = pv.run("delete", f"{path}/{obj_id}")
            if rc != 0:
                module.fail_json(msg=f"pvesh delete failed: {err.strip() or out.strip()}")
        module.exit_json(changed=True, action="deleted", object=current)

    def build_args(items):
        args = []
        for k, v in items:
            if v is None:
                continue
            for val in to_cli(v, k, repeat):
                args += [f"--{k}", val]
        return args

    if current is None:
        if p["id_in_path"]:
            create_path, args = f"{path}/{obj_id}", build_args(params.items())
        else:
            create_path, args = path, [f"--{p['id_key']}", p["id"]] + build_args(params.items())
        if not module.check_mode:
            rc, out, err = pv.run("create", create_path, args)
            if rc != 0:
                module.fail_json(msg=f"pvesh create {path} {p['id']} failed: {err.strip() or out.strip()}")
            current = pv.get_object(f"{path}/{obj_id}") or {}
        module.exit_json(changed=True, action="created", object=current, diff_keys=sorted(params))

    diff = []
    to_delete = []
    for k, v in params.items():
        if k in p["update_ignore"] or k in secret_keys:
            continue
        if v is None:
            if k in current:
                to_delete.append(k)
            continue
        if k not in current or not same(v, current[k]):
            diff.append(k)
    send_secrets = p["update_secrets"]
    if not diff and not to_delete and not send_secrets:
        module.exit_json(changed=False, action="none", object=current, diff_keys=[])
    upd = [(k, params[k]) for k in diff]
    upd += [(k, params[k]) for k in p["update_always"] if k not in diff and params.get(k) is not None]
    if send_secrets:
        upd += [(k, params[k]) for k in secret_keys if params.get(k) is not None]
    args = build_args(upd)
    if to_delete:
        args += ["--delete", ",".join(to_delete)]
    if not module.check_mode:
        rc, out, err = pv.run("set", f"{path}/{obj_id}", args)
        if rc != 0:
            module.fail_json(msg=f"pvesh set {path}/{obj_id} failed: {err.strip() or out.strip()}")
        current = pv.get_object(f"{path}/{obj_id}") or current
    module.exit_json(changed=True, action="updated", object=current, diff_keys=diff + to_delete)


if __name__ == "__main__":
    main()
