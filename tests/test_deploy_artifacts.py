"""Deployment artifacts: the Kubernetes overlays and Terraform stacks pass their validators, and the
validators are proven to catch real mistakes (each mutation below must turn a PASS into a FAIL).
Also: optional container test (DLP_DOCKER_TESTS=1) that builds and runs the image read-only and non-root.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


vd = _load("validate_deploy")
vt = _load("validate_terraform")
OVERLAYS = ["aws", "azure", "gcp", "alibaba", "generic"]
CLOUDS = ["aws", "azure", "gcp", "alibaba"]


def k8s_errors(k8s_root: Path, overlay: str) -> list[str]:
    ov = k8s_root / "overlays" / overlay
    try:
        docs = vd.render(ov)
        if (ov / "cluster" / "kustomization.yaml").exists():
            docs += vd.render(ov / "cluster")
    except Exception as e:  # noqa: BLE001
        return [f"render failed: {e}"]
    return vd.check(overlay, docs)[0]


@pytest.mark.parametrize("overlay", OVERLAYS)
def test_overlays_pass(overlay):
    assert k8s_errors(ROOT / "deploy" / "k8s", overlay) == []


@pytest.mark.parametrize("cloud", CLOUDS)
def test_terraform_passes(cloud):
    assert vt.check_stack(ROOT / "deploy" / "terraform" / cloud) == []


def test_every_overlay_renders_all_core_objects():
    for ov in OVERLAYS:
        kinds = {d["kind"] for d in vd.render(ROOT / "deploy" / "k8s" / "overlays" / ov)}
        assert {"Deployment", "Service", "Ingress", "HorizontalPodAutoscaler", "PodDisruptionBudget",
                "NetworkPolicy", "CronJob", "ConfigMap", "Namespace"} <= kinds, ov
        assert ("ExternalSecret" in kinds) == (ov != "generic"), ov


# ---------------------------------------------------------------------------- k8s mutations
def _yaml_edit(path: Path, fn):
    docs = list(yaml.safe_load_all(path.read_text()))
    fn(docs)
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False))


K8S_MUTATIONS = {
    "base image rule shadows overlays": (
        "base/kustomization.yaml", lambda d: d[0].update(images=[{"name": "dlp", "newName": "REG/dlp", "newTag": "1"}]),
        "not set by overlay"),
    "writable root filesystem": (
        "base/deployment.yaml",
        lambda d: d[0]["spec"]["template"]["spec"]["containers"][0]["securityContext"].pop("readOnlyRootFilesystem"),
        "readOnlyRootFilesystem"),
    "probe on a route the app lacks": (
        "base/deployment.yaml",
        lambda d: d[0]["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"].update(path="/ready"),
        "not an app route"),
    "typo in env var name": (
        "base/configmap.yaml", lambda d: d[0]["data"].update(DLP_OIDC_ISUER="x"), "not read by the app"),
    "ingress points at wrong port": (
        "base/ingress.yaml",
        lambda d: d[0]["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["port"].update(name="web"),
        "does not match Service"),
    "no default-deny network policy": (
        "base/networkpolicy.yaml", lambda d: d.pop(0), "default-deny"),
    "root user allowed": (
        "base/deployment.yaml",
        lambda d: d[0]["spec"]["template"]["spec"]["securityContext"].update(runAsNonRoot=False), "runAsNonRoot"),
    "service selector drift": (
        "base/service.yaml", lambda d: d[0]["spec"]["selector"].update(component="api"), "Service selector"),
}


@pytest.mark.parametrize("name", list(K8S_MUTATIONS))
def test_k8s_validator_catches(tmp_path, name):
    rel, fn, expect = K8S_MUTATIONS[name]
    root = tmp_path / "k8s"
    shutil.copytree(ROOT / "deploy" / "k8s", root)
    _yaml_edit(root / rel, fn)
    errs = [e for ov in OVERLAYS for e in k8s_errors(root, ov)]
    assert any(expect in e for e in errs), errs


def test_k8s_validator_catches_missing_overlay_namespace(tmp_path):
    root = tmp_path / "k8s"
    shutil.copytree(ROOT / "deploy" / "k8s", root)
    p = root / "overlays" / "aws" / "kustomization.yaml"
    p.write_text("\n".join(l for l in p.read_text().splitlines() if not l.startswith("namespace:")))
    assert any("not in namespace dlp" in e for e in k8s_errors(root, "aws"))


def test_k8s_validator_catches_bad_patch_target(tmp_path):
    root = tmp_path / "k8s"
    shutil.copytree(ROOT / "deploy" / "k8s", root)
    p = root / "overlays" / "azure" / "kustomization.yaml"
    p.write_text(p.read_text().replace("{kind: Ingress, name: dlp}", "{kind: Ingress, name: dlp-web}"))
    assert any("render failed" in e for e in k8s_errors(root, "azure"))


# ---------------------------------------------------------------------------- terraform mutations
TF_MUTATIONS = {
    "undeclared variable": ("aws", "main.tf", "var.vpc_cidr", "var.vpc_cdir", "used but not declared"),
    "unbalanced braces": ("azure", "main.tf", "resource \"azurerm_resource_group\" \"dlp\" {",
                          "resource \"azurerm_resource_group\" \"dlp\" {{", "unbalanced"),
    "secret renamed vs overlay": ("aws", "main.tf", '"dlp/prod/app"', '"dlp/production/app"',
                                  "Terraform does not create it"),
    "armor policy renamed vs overlay": ("gcp", "main.tf", '"dlp-armor-policy"', '"dlp-armor"',
                                        "does not create"),
    "workload identity subject wrong": ("gcp", "main.tf", "[dlp/dlp-secrets-reader]", "[dlp/eso]",
                                        "workload-identity subject"),
    "dangling resource reference": ("alibaba", "main.tf", "alicloud_vpc.dlp.id", "alicloud_vpc.main.id",
                                    "no such resource"),
    "secret carries unknown env var": ("azure", "main.tf", "DLP_EVIDENCE_KEYS = local.fernet_key",
                                       "DLP_EVIDENCE_KEYS = local.fernet_key\n    DLP_EVIDENCE_KEY_OLD = \"x\"",
                                       "not read by the app"),
}


@pytest.mark.parametrize("name", list(TF_MUTATIONS))
def test_terraform_validator_catches(tmp_path, monkeypatch, name):
    cloud, f, old, new, expect = TF_MUTATIONS[name]
    tf = tmp_path / "terraform"
    shutil.copytree(ROOT / "deploy" / "terraform", tf)
    p = tf / cloud / f
    assert old in p.read_text()
    p.write_text(p.read_text().replace(old, new, 1))
    monkeypatch.setattr(vt, "TF", tf)
    errs = vt.check_stack(tf / cloud)
    assert any(expect in e for e in errs), errs


def test_terraform_validator_catches_missing_required_tfvar(tmp_path):
    tf = tmp_path / "terraform"
    shutil.copytree(ROOT / "deploy" / "terraform", tf)
    ex = tf / "aws" / "terraform.tfvars.example"
    ex.write_text("\n".join(l for l in ex.read_text().splitlines() if not l.startswith("api_allowed_cidrs")))
    assert any("misses required variable api_allowed_cidrs" in e for e in vt.check_stack(tf / "aws"))


# ---------------------------------------------------------------------------- container (opt-in)
def _docker_ok() -> bool:
    return os.environ.get("DLP_DOCKER_TESTS") == "1" and shutil.which("docker") is not None and \
        subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _docker_ok(), reason="set DLP_DOCKER_TESTS=1 with a working Docker daemon")
def test_container_runs_read_only_non_root_and_enforces_prod_config(tmp_path):
    from conftest import PG_URL
    from cryptography.fernet import Fernet
    from dlp.rbac import token_hash
    base = os.environ.get("DLP_DOCKER_BASE")          # e.g. dlp-localbase:test when Docker Hub is unreachable
    args = ["docker", "build", "-q", "-t", "dlp:pytest", str(ROOT)]
    if base:
        args[2:2] = ["--build-arg", f"BASE_IMAGE={base}", "--build-arg", "INSTALL_DEPS=0"]
    subprocess.run(args, check=True, capture_output=True, timeout=600)
    users = tmp_path / "users.yaml"
    users.write_text(yaml.safe_dump({"users": {
        "ops": {"roles": ["admin"], "token_sha256": token_hash("tok-ops")},          # human: must be refused
        "svc": {"roles": ["ingest_service"], "token_sha256": token_hash("tok-svc")}}}))
    users.chmod(0o644)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    env = ["-e", f"DLP_DATABASE_URL={PG_URL}", "-e", f"DLP_EVIDENCE_KEYS={Fernet.generate_key().decode()}",
           "-e", f"DLP_PORT={port}", "-e", "DLP_USERS_FILE=/cfg/users.yaml"]
    name = f"dlp-pytest-{port}"
    subprocess.run(["docker", "run", "-d", "--name", name, "--network", "host", "--read-only", "--tmpfs", "/tmp",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-v", f"{users}:/cfg/users.yaml:ro",
                    *env, "dlp:pytest"], check=True, capture_output=True)
    try:
        for _ in range(40):
            try:
                if json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=1))["status"] == "ready":
                    break
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
        else:
            pytest.fail(subprocess.run(["docker", "logs", name], capture_output=True, text=True).stdout[-2000:])
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/me", headers={"Authorization": "Bearer tok-svc"})
        assert json.load(urllib.request.urlopen(req))["roles"] == ["ingest_service"]
        human = urllib.request.Request(f"http://127.0.0.1:{port}/api/me", headers={"Authorization": "Bearer tok-ops"})
        with pytest.raises(urllib.error.HTTPError) as ei:                          # production: MFA sign-in only
            urllib.request.urlopen(human)
        assert ei.value.code == 401
        cfg = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/auth/config"))
        assert cfg["require_mfa"] is True and cfg["local_accounts"] is True and cfg["static_tokens"] is False
        uid = subprocess.run(["docker", "exec", name, "python3", "-c", "import os;print(os.getuid())"],
                             capture_output=True, text=True).stdout.strip()
        assert uid == "10001"
        w = subprocess.run(["docker", "exec", name, "python3", "-c", "open('/app/x','w')"], capture_output=True)
        assert w.returncode != 0                                                   # read-only root filesystem
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True).stdout
        assert any(line.startswith("{") and json.loads(line).get("logger") == "dlp.http"
                   for line in logs.splitlines() if line.startswith("{"))          # structured JSON logs
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    bad = subprocess.run(["docker", "run", "--rm", "--network", "host", "-e", "DLP_DATABASE_URL=sqlite:////tmp/x",
                          "-e", "DLP_DEV_MODE=1", "dlp:pytest"], capture_output=True, text=True, timeout=60)
    assert bad.returncode != 0 and "not allowed in production" in (bad.stdout + bad.stderr)


def test_image_installs_pdf_and_ocr_tools():
    """The production image must ship the extractors dlp/extract.py calls (else PDFs/images are uninspectable)."""
    df = (ROOT / "Dockerfile").read_text()
    for pkg in ("tesseract-ocr", "tesseract-ocr-eng", "poppler-utils"):
        assert pkg in df
