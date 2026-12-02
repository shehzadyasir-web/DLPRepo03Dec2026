#!/usr/bin/env python3
"""Render every Kustomize overlay (without kubectl) and check it against deployment invariants.

Implements the subset of Kustomize this repo uses, with Kustomize's semantics (each kustomization's own
transformers run on its own output, so a base `images:` rule renames images before an overlay sees them):
resources (files + directories), namespace, labels, images, JSON6902 patches with targets, secretGenerator.

Usage: python3 scripts/validate_deploy.py [--write]   (--write saves deploy/k8s/rendered/<overlay>.yaml)
Exit status 1 on any failed check. Placeholders (UPPER_CASE values to fill in) are listed, not failed.
"""
from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
K8S = ROOT / "deploy" / "k8s"
CLUSTER_SCOPED = {"Namespace", "IngressClass", "AlbConfig", "ClusterRole", "ClusterRoleBinding", "ClusterSecretStore"}
KNOWN = {
    ("v1", "Namespace"), ("v1", "ServiceAccount"), ("v1", "ConfigMap"), ("v1", "Secret"), ("v1", "Service"),
    ("apps/v1", "Deployment"), ("networking.k8s.io/v1", "Ingress"), ("networking.k8s.io/v1", "IngressClass"),
    ("networking.k8s.io/v1", "NetworkPolicy"), ("autoscaling/v2", "HorizontalPodAutoscaler"),
    ("policy/v1", "PodDisruptionBudget"), ("batch/v1", "CronJob"), ("external-secrets.io/v1", "ExternalSecret"),
    ("external-secrets.io/v1", "SecretStore"), ("networking.gke.io/v1", "ManagedCertificate"),
    ("cloud.google.com/v1", "BackendConfig"), ("networking.gke.io/v1beta1", "FrontendConfig"),
    ("alibabacloud.com/v1", "AlbConfig"),
}
EXTRA_ENV = {"DLP_HOST", "DLP_PORT", "DLP_MIGRATE_ON_START", "DLP_DATA_DIR", "WEB_CONCURRENCY",
             "FORWARDED_ALLOW_IPS", "DLP_THREADS", "DLP_TIMEOUT"}


# ------------------------------------------------------------------------------------------ JSON patch
def _ptr(path: str) -> list[str]:
    return [p.replace("~1", "/").replace("~0", "~") for p in path.lstrip("/").split("/")]


def json_patch(doc: dict, ops: list[dict]) -> dict:
    doc = copy.deepcopy(doc)
    for op in ops:
        parts = _ptr(op["path"])
        parent = doc
        for p in parts[:-1]:
            parent = parent[int(p)] if isinstance(parent, list) else parent[p]     # KeyError => bad path
        last = parts[-1]
        if op["op"] in ("add", "replace"):
            if op["op"] == "replace" and (last not in parent if isinstance(parent, dict) else False):
                raise KeyError(f"replace of missing path {op['path']}")
            if isinstance(parent, list):
                parent.insert(len(parent) if last == "-" else int(last), op["value"]) if op["op"] == "add" \
                    else parent.__setitem__(int(last), op["value"])
            else:
                parent[last] = op["value"]
        elif op["op"] == "remove":
            if isinstance(parent, list):
                parent.pop(int(last))
            else:
                del parent[last]                                                    # KeyError => bad path
        else:
            raise ValueError(f"unsupported op {op['op']}")
    return doc


# ------------------------------------------------------------------------------------------ renderer
def load_docs(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def pod_specs(d: dict):
    if d["kind"] == "Deployment":
        yield d["spec"]["template"]["spec"]
    elif d["kind"] == "CronJob":
        yield d["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def render(kdir: Path) -> list[dict]:
    k = yaml.safe_load((kdir / "kustomization.yaml").read_text())
    docs: list[dict] = []
    for r in k.get("resources", []):
        p = (kdir / r).resolve()
        docs += render(p) if p.is_dir() else load_docs(p)
    for g in k.get("secretGenerator", []):
        data = {}
        for env in g.get("envs", []):
            f = kdir / env
            f = f if f.exists() else kdir / (env + ".example")
            for line in f.read_text().splitlines():
                if line.strip() and not line.startswith("#"):
                    key, _, val = line.partition("=")
                    data[key] = val
        for fl in g.get("files", []):
            data[Path(fl).name] = "<from file>"
        docs.append({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": g["name"]}, "stringData": data})
    for pt in k.get("patches", []):
        t = pt["target"]
        hits = [i for i, d in enumerate(docs) if d["kind"] == t["kind"] and d["metadata"]["name"] == t["name"]]
        if not hits:
            raise LookupError(f"{kdir.name}: patch target {t} not found")
        for i in hits:
            docs[i] = json_patch(docs[i], yaml.safe_load(pt["patch"]))
    for img in k.get("images", []):
        hit = False
        for d in docs:
            for ps in pod_specs(d):
                for c in ps.get("containers", []):
                    if c["image"].split(":")[0] == img["name"]:
                        c["image"] = f"{img.get('newName', img['name'])}:{img.get('newTag', 'latest')}"
                        hit = True
        if not hit:      # kustomize silently ignores this; it means the overlay's registry/tag is never applied
            raise LookupError(f"{kdir.name}: image rule for '{img['name']}' matched no container "
                              f"(image not set by overlay - renamed earlier?)")
    for lab in k.get("labels", []):
        for d in docs:
            d["metadata"].setdefault("labels", {}).update(lab["pairs"])
    if k.get("namespace"):
        for d in docs:
            if d["kind"] not in CLUSTER_SCOPED:
                d["metadata"]["namespace"] = k["namespace"]
    return docs


# ------------------------------------------------------------------------------------------ checks
def documented_env() -> set[str]:
    return set(re.findall(r"\b(DLP_[A-Z_]+)\b", (ROOT / "dlp" / "config.py").read_text())) | EXTRA_ENV


def app_routes() -> set[str]:
    return set(re.findall(r'@app\.get\("([^"]+)"\)', (ROOT / "dlp" / "app.py").read_text()))


def check(name: str, docs: list[dict]) -> tuple[list[str], list[str]]:
    errs: list[str] = []
    by = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    names = lambda kind: {n for (k, n) in by if k == kind}  # noqa: E731
    for d in docs:
        if (d.get("apiVersion"), d.get("kind")) not in KNOWN:
            errs.append(f"unknown apiVersion/kind {d.get('apiVersion')}/{d.get('kind')}")
        if d["kind"] not in CLUSTER_SCOPED and d["metadata"].get("namespace") != "dlp":
            errs.append(f"{d['kind']}/{d['metadata']['name']} not in namespace dlp")
    secrets_available = names("Secret") | {d["spec"]["target"]["name"] for d in docs if d["kind"] == "ExternalSecret"}
    routes = app_routes()
    dep = by.get(("Deployment", "dlp"))
    if not dep:
        return [f"{name}: Deployment dlp missing"], []
    pod_labels = dep["spec"]["template"]["metadata"]["labels"]
    if dep["spec"]["selector"]["matchLabels"].items() - pod_labels.items():
        errs.append("Deployment selector does not match pod labels")
    for d in [x for x in docs if x["kind"] in ("Deployment", "CronJob")]:
        for ps in pod_specs(d):
            sc = ps.get("securityContext", {})
            where = f"{d['kind']}/{d['metadata']['name']}"
            if sc.get("runAsNonRoot") is not True:
                errs.append(f"{where}: runAsNonRoot must be true")
            if sc.get("seccompProfile", {}).get("type") != "RuntimeDefault":
                errs.append(f"{where}: seccompProfile RuntimeDefault required (PSS restricted)")
            if ps.get("automountServiceAccountToken") is not False:
                errs.append(f"{where}: automountServiceAccountToken should be false")
            for v in ps.get("volumes", []):
                if "hostPath" in v:
                    errs.append(f"{where}: hostPath volume not allowed")
                ref = (v.get("secret") or {}).get("secretName")
                if ref and ref not in secrets_available and not v["secret"].get("optional"):
                    errs.append(f"{where}: volume secret {ref} is never created")
            for c in ps["containers"]:
                img = c["image"]
                if ":" not in img or img.split(":")[0] == "dlp" or img.endswith(":latest"):
                    errs.append(f"{where}: image '{img}' not set by overlay (or uses :latest)")
                csc = c.get("securityContext", {})
                if csc.get("readOnlyRootFilesystem") is not True:
                    errs.append(f"{where}: readOnlyRootFilesystem must be true")
                if csc.get("allowPrivilegeEscalation") is not False:
                    errs.append(f"{where}: allowPrivilegeEscalation must be false")
                if "ALL" not in csc.get("capabilities", {}).get("drop", []):
                    errs.append(f"{where}: must drop ALL capabilities")
                res = c.get("resources", {})
                if not res.get("requests") or not res.get("limits", {}).get("memory"):
                    errs.append(f"{where}: resource requests and memory limit required")
                if not any(m["mountPath"] == "/tmp" for m in c.get("volumeMounts", [])):
                    errs.append(f"{where}: /tmp must be a writable volume (read-only root fs)")
                for ef in c.get("envFrom", []):
                    if "configMapRef" in ef and ef["configMapRef"]["name"] not in names("ConfigMap"):
                        errs.append(f"{where}: ConfigMap {ef['configMapRef']['name']} missing")
                    if "secretRef" in ef and ef["secretRef"]["name"] not in secrets_available:
                        errs.append(f"{where}: Secret {ef['secretRef']['name']} is never created")
                for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
                    if d["kind"] == "Deployment":
                        path = c.get(probe, {}).get("httpGet", {}).get("path")
                        if path not in routes:
                            errs.append(f"{where}: {probe} path {path!r} is not an app route {sorted(routes)}")
    ports = {p["name"]: p["containerPort"] for c in dep["spec"]["template"]["spec"]["containers"] for p in c["ports"]}
    svc = by.get(("Service", "dlp"))
    if svc["spec"]["selector"].items() - pod_labels.items():
        errs.append("Service selector does not match pods")
    for p in svc["spec"]["ports"]:
        if p["targetPort"] not in ports and p["targetPort"] not in ports.values():
            errs.append(f"Service targetPort {p['targetPort']} not a container port")
    svc_ports = {p["name"] for p in svc["spec"]["ports"]}
    for ing in [d for d in docs if d["kind"] == "Ingress"]:
        for rule in ing["spec"]["rules"]:
            for path in rule["http"]["paths"]:
                b = path["backend"]["service"]
                if b["name"] not in names("Service") or b["port"].get("name") not in svc_ports:
                    errs.append(f"Ingress backend {b} does not match Service")
        cls = ing["spec"].get("ingressClassName")
        ann = ing["metadata"].get("annotations", {})
        if not cls and "kubernetes.io/ingress.class" not in ann:
            errs.append("Ingress has no class")
        if cls and cls.startswith("dlp-") and cls not in names("IngressClass"):
            errs.append(f"IngressClass {cls} not defined")
        if "networking.gke.io/managed-certificates" in ann and ann["networking.gke.io/managed-certificates"] not in names("ManagedCertificate"):
            errs.append("ManagedCertificate referenced by Ingress missing")
        fc = ann.get("networking.gke.io/v1beta1.FrontendConfig")
        if fc and fc not in names("FrontendConfig"):
            errs.append("FrontendConfig referenced by Ingress missing")
    bc = svc["metadata"].get("annotations", {}).get("cloud.google.com/backend-config")
    if bc:
        import json
        for v in json.loads(bc).values():
            if v not in names("BackendConfig"):
                errs.append(f"BackendConfig {v} missing")
    hpa = by.get(("HorizontalPodAutoscaler", "dlp"))
    if not hpa or ("Deployment", hpa["spec"]["scaleTargetRef"]["name"]) not in by:
        errs.append("HPA missing or targets unknown Deployment")
    pdb = by.get(("PodDisruptionBudget", "dlp"))
    if not pdb or pdb["spec"]["selector"]["matchLabels"].items() - pod_labels.items():
        errs.append("PDB missing or selector does not match pods")
    nps = [d for d in docs if d["kind"] == "NetworkPolicy"]
    if not any(n["spec"]["podSelector"] == {} and set(n["spec"]["policyTypes"]) == {"Ingress", "Egress"} for n in nps):
        errs.append("default-deny NetworkPolicy missing")
    for ss in [d for d in docs if d["kind"] == "SecretStore"]:
        prov = next(iter(ss["spec"]["provider"].values()))
        sa = (prov.get("serviceAccountRef") or prov.get("auth", {}).get("jwt", {}).get("serviceAccountRef")
              or prov.get("auth", {}).get("workloadIdentity", {}).get("serviceAccountRef") or {}).get("name")
        if sa and sa not in names("ServiceAccount"):
            errs.append(f"SecretStore references missing ServiceAccount {sa}")
    for es in [d for d in docs if d["kind"] == "ExternalSecret"]:
        if es["spec"]["secretStoreRef"]["name"] not in names("SecretStore"):
            errs.append(f"ExternalSecret {es['metadata']['name']} references missing SecretStore")
    known_env = documented_env()
    env_keys = set()
    for d in docs:
        if d["kind"] == "ConfigMap":
            env_keys |= set(d["data"])
        if d["kind"] == "Secret" and d["metadata"]["name"] == "dlp-secrets":
            env_keys |= set(d.get("stringData", {}))
        if d["kind"] in ("Deployment",):
            for c in d["spec"]["template"]["spec"]["containers"]:
                env_keys |= {e["name"] for e in c.get("env", [])}
    for k in sorted(env_keys - known_env):
        errs.append(f"environment variable {k} is not read by the app (typo?)")
    text = yaml.safe_dump_all(docs)
    placeholders = sorted(set(re.findall(r"\b(?:AWS|AZURE|GCP|GKE|ALIBABA|ACK|ACM)_[A-Z0-9_]+\b", text)))
    return errs, placeholders


def main() -> int:
    write = "--write" in sys.argv
    failed = False
    for ov in sorted((K8S / "overlays").iterdir()):
        try:
            docs = render(ov)
            if (ov / "cluster" / "kustomization.yaml").exists():      # cluster-scoped companion (applied separately)
                docs += render(ov / "cluster")
            errs, ph = check(ov.name, docs)
        except Exception as e:  # noqa: BLE001 - rendering error is a failure
            errs, ph, docs = [f"render failed: {type(e).__name__}: {e}"], [], []
        status = "FAIL" if errs else "PASS"
        failed |= bool(errs)
        kinds = sorted({d['kind'] for d in docs})
        print(f"[{status}] {ov.name:8} {len(docs):2} objects ({', '.join(kinds)})")
        for e in errs:
            print(f"         - {e}")
        if ph:
            print(f"         placeholders to fill: {', '.join(ph)}")
        if write and docs:
            out = K8S / "rendered" / f"{ov.name}.yaml"
            out.parent.mkdir(exist_ok=True)
            out.write_text("# GENERATED by scripts/validate_deploy.py --write (reference only; deploy with kustomize)\n"
                           + yaml.safe_dump_all(docs, sort_keys=False))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
