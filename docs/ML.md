# TabPFN Machine Learning Module (`[ml]` extra)

`sap-config-code-agent` integrates the open-source [`tabpfn`](https://github.com/PriorLabs/TabPFN) tabular foundation model as an optional extra (`[ml]`) for two real ML tasks:

1. **Master-Data Quality Screening (`sap_ml_screen_master_data`)**: scores replicated master-data records (e.g. from SAP Business Accelerator Hub OData replication) for statistical anomalies and deterministic inconsistencies (missing common fields, sparse records, unmasked PII leaks) before sandbox reproduction.
2. **Work-Item Triage (`sap_ml_triage`)**: classifies incoming SAP work items into `work_type` (`fix` vs `build`) and `area` (`config` vs `code` vs `extension`) trained on a ticket history CSV (ships with `data/ticket_history_seed.csv`), and returns a deterministic held-out accuracy report alongside every prediction.

## Installation

```bash
pip install -e ".[ml]"
```

If `[ml]` is not installed, calling `sap_ml_screen_master_data` or `sap_ml_triage` returns an explicit dependency error (`MlDependencyError`) rather than silently falling back to a mock.

## Model Weights & Licensing

- **No weights are vendored** in this repository.
- At runtime, the `tabpfn` package downloads pretrained checkpoint weights from Hugging Face (`Prior-Labs/TabPFN-v2-clf` or the configured TabPFN v2/v2.5 checkpoint).
- **Code license**: The `tabpfn` Python package source code is licensed under **Apache-2.0** (Prior Labs).
- **Weights license**: TabPFN pretrained model weights are distributed by Prior Labs under the **Prior Labs License** (Apache-2.0 with attribution / model-specific terms depending on checkpoint version — review the checkpoint's `LICENSE` on Hugging Face before commercial redistribution). Some newer TabPFN checkpoints on Hugging Face require accepting the model license and setting `HF_TOKEN` in your environment.
- Because `sap-config-code-agent` itself is MIT-licensed and does not vendor any model weights, each user/company installs `tabpfn` and accepts the upstream weights license independently.
