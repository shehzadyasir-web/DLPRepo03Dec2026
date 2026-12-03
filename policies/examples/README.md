# Policy examples

Each file is a **fragment** to merge into `policies/default.yaml` through the console's policy workflow:
draft, dry-run against the fixture corpus, approval by a second person, then activation. Start every new rule
in `monitor` mode (the channel mode) or with `action: alert`, and review its incidents before enforcing.
`tests/test_policy_examples.py` merges each fragment into the default policy and validates it with the real
engine, so these examples stay loadable.

| File | What it shows |
|---|---|
| `finance-pc-strict.yaml` | Stricter rules for one enrolled device group: block PAN/IBAN to any USB, justify uploads |
| `ai-assistant-coaching.yaml` | Generative-AI use: warn on internal data, block credentials/IDs, justify source code |
| `source-code-protection.yaml` | Source code to USB / personal cloud: block with IT override; engineering share exempt |
| `full-content-evidence.yaml` | Turn on full-content capture for high-severity endpoint and email incidents (30 days) |
| `fail-closed-cde.yaml` | Endpoint channel enforcing, fail-closed, for CDE admin workstations |
| `malaysia-fintech.yaml` | PDPA / RMiT compliance tags for MyKad exfiltration and breach-assessment alerts |
