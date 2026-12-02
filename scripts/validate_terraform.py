#!/usr/bin/env python3
"""Offline structural checks for deploy/terraform/<cloud> (no terraform binary or provider download needed).

This is NOT a substitute for `terraform validate` (provider schemas are not checked). It catches the
mistakes that survive code review most often, and keeps Terraform and the Kubernetes overlays consistent:
  * balanced braces / brackets / parentheses (strings, heredocs and comments respected)
  * every var.X, local.X, module.X, data.T.N and resource reference T.N is declared
  * terraform.tfvars.example sets every required variable and only declared ones
  * required_providers declares every provider prefix used by resources
  * names the overlay depends on exist in Terraform: secret names, IAM/RAM role, workload-identity subject,
    GCP edge objects (static IP, SSL policy, Cloud Armor policy)
  * secrets written by Terraform only contain environment variables the app actually reads
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TF = ROOT / "deploy" / "terraform"
OV = ROOT / "deploy" / "k8s" / "overlays"
PREFIXES = ("aws_", "azurerm_", "google_", "alicloud_", "random_")
BUILTIN_ROOTS = {"var", "local", "module", "data", "each", "count", "self", "path", "terraform"}


def strip(text: str) -> str:
    """Remove comments, heredoc bodies and string contents (keep quotes) so structure can be checked."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            i = text.index("*/", i) + 2
        elif text.startswith("<<", i) and re.match(r"<<-?([A-Z]+)", text[i:]):
            tag = re.match(r"<<-?([A-Z]+)", text[i:]).group(1)
            i = re.search(rf"\n\s*{tag}\b", text[i:]).end() + i
            out.append('""')
        elif c == '"':
            j, depth = i + 1, 0
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text.startswith("${", j):
                    depth += 1
                    out.append(text[j + 2: text.index("}", j)] + " ")   # keep interpolation expressions
                if text[j] == "}" and depth:
                    depth -= 1
                if text[j] == '"' and not depth:
                    break
                j += 1
            out.append('""')
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_stack(d: Path) -> list[str]:
    errs: list[str] = []
    raw = "\n".join(p.read_text() for p in sorted(d.glob("*.tf")))
    code = strip(raw)
    for o, c in ("{}", "[]", "()"):
        if code.count(o) != code.count(c):
            errs.append(f"unbalanced {o}{c}: {code.count(o)} vs {code.count(c)}")
    variables = set(re.findall(r'^variable\s+"(\w+)"', raw, re.M))
    required = {v for v in variables
                if "default" not in re.search(rf'variable\s+"{v}"\s*\{{(.*?)\n\}}', raw, re.S | re.M).group(1)
                and not re.search(rf'variable\s+"{v}"\s*{{[^}}]*default', raw)}
    resources = set(re.findall(r'^resource\s+"(\w+)"\s+"(\w+)"', raw, re.M))
    datas = set(re.findall(r'^data\s+"(\w+)"\s+"(\w+)"', raw, re.M))
    modules = set(re.findall(r'^module\s+"(\w+)"', raw, re.M))
    locals_ = set()
    for block in re.findall(r"^locals\s*\{(.*?)^\}", raw, re.S | re.M):
        locals_ |= set(re.findall(r"^\s{2}(\w+)\s*=", block, re.M))
    for v in set(re.findall(r"\bvar\.(\w+)", code)) - variables:
        errs.append(f"var.{v} used but not declared")
    for v in set(re.findall(r"\blocal\.(\w+)", code)) - locals_:
        errs.append(f"local.{v} used but not declared")
    for m in set(re.findall(r"\bmodule\.(\w+)", code)) - modules:
        errs.append(f"module.{m} used but not declared")
    for t, nm in set(re.findall(r"\bdata\.(\w+)\.(\w+)", code)) - datas:
        errs.append(f"data.{t}.{nm} used but not declared")
    for t, nm in set(re.findall(r"(?<![\w.])((?:aws|azurerm|google|alicloud|random)_\w+)\.(\w+)", code)):
        if (t, nm) not in resources:
            errs.append(f"{t}.{nm} referenced but no such resource")
    unused = variables - set(re.findall(r"\bvar\.(\w+)", code))
    for v in sorted(unused):
        errs.append(f"variable {v} declared but never used")
    providers = set(re.findall(r"^\s+(\w+)\s*=\s*\{\s*source", raw, re.M))
    for t, _ in resources | datas:
        if t.split("_")[0] not in providers:
            errs.append(f"provider for {t} missing from required_providers")
    ex = d / "terraform.tfvars.example"
    if ex.exists():
        keys = set(re.findall(r"^(\w+)\s*=", ex.read_text(), re.M))
        for k in sorted(keys - variables):
            errs.append(f"tfvars example sets undeclared variable {k}")
        for k in sorted(required - keys):
            errs.append(f"tfvars example misses required variable {k}")
    else:
        errs.append("terraform.tfvars.example missing")
    # secrets written by terraform must only carry env vars the app reads
    known_env = set(re.findall(r"\b(DLP_[A-Z_]+)\b", (ROOT / "dlp" / "config.py").read_text()))
    for k in set(re.findall(r"\b(DLP_[A-Z_]+)\s*=", raw)) - known_env:
        errs.append(f"secret key {k} is not read by the app")
    for k in ("DLP_DATABASE_URL", "DLP_EVIDENCE_KEYS"):
        if k not in raw:
            errs.append(f"{k} is not provisioned into the secret store")
    # cross-check with the overlay of the same cloud
    ov = OV / d.name
    if ov.exists():
        ov_text = "\n".join(p.read_text() for p in ov.rglob("*.yaml"))
        for doc in yaml.safe_load_all(ov_text):
            if not doc or doc.get("kind") != "ExternalSecret":
                continue
            keys = [x["extract"]["key"] for x in doc["spec"].get("dataFrom", [])] + \
                   [x["remoteRef"]["key"] for x in doc["spec"].get("data", [])]
            for k in keys:
                if f'"{k}"' not in raw:
                    errs.append(f"overlay reads secret '{k}' but Terraform does not create it")
        if "dlp-secrets-reader" in ov_text and "dlp-secrets-reader" not in raw:
            errs.append("overlay expects identity 'dlp-secrets-reader' that Terraform does not create")
        sa = re.search(r"kind: ServiceAccount\s+metadata:\s+name: (dlp-secrets-reader)", ov_text)
        if sa and not re.search(r"dlp[:/]dlp-secrets-reader", raw):
            errs.append("workload-identity subject for dlp/dlp-secrets-reader not bound in Terraform")
        for name in re.findall(r"(?:global-static-ip-name|sslPolicy|securityPolicy:\s*\{name):\s*\"?([\w-]+)", ov_text):
            if f'"{name}"' not in raw:
                errs.append(f"overlay references '{name}' that Terraform does not create")
    return errs


def main() -> int:
    bad = False
    for d in sorted(p for p in TF.iterdir() if p.is_dir()):
        errs = check_stack(d)
        n_res = len(re.findall(r'^(?:resource|module)\s+"', "\n".join(p.read_text() for p in d.glob("*.tf")), re.M))
        print(f"[{'FAIL' if errs else 'PASS'}] {d.name:8} {n_res} resources/modules")
        for e in errs:
            print(f"         - {e}")
        bad |= bool(errs)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
