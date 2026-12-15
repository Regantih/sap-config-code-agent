"""Real TabPFN-backed master-data quality screening and work-item triage.

Requires the optional [ml] extra: `pip install -e ".[ml]"` (uses the open-source `tabpfn` package).
Model weights are NEVER vendored in this repository; see docs/ML.md for the TabPFN weights license.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any


class MlDependencyError(RuntimeError):
    """Raised when the optional [ml] extra (tabpfn, numpy, scikit-learn) is not installed."""


class MlRuntimeError(MlDependencyError):
    """Raised when TabPFN fails at runtime due to licensing (TABPFN_TOKEN), weight download, or version mismatch."""


def _import_ml_deps() -> tuple[Any, Any]:
    try:
        import numpy as np  # type: ignore[import-not-found]
        from tabpfn import TabPFNClassifier  # type: ignore[import-not-found]
    except ImportError as exc:
        raise MlDependencyError(
            "TabPFN ML features require the optional [ml] extra (tabpfn>=2.0,<2.1, scikit-learn<1.8). "
            "Install with: pip install -e '.[ml]'"
        ) from exc
    return np, TabPFNClassifier


def _invoke_tabpfn(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke a TabPFN fit/predict call, translating license/download/compat errors into a clear BYO message."""
    try:
        return fn(*args, **kwargs)
    except MlDependencyError:
        raise
    except Exception as exc:
        err_name = type(exc).__name__
        err_msg = str(exc)
        low = f"{err_name} {err_msg}".lower()
        if any(
            tok in low
            for tok in ("license", "token", "tabpfn", "huggingface", "download", "401", "403", "is_pandas_df")
        ):
            raise MlRuntimeError(
                f"TabPFN could not load model weights ({err_name}: {err_msg}). "
                "For ungated v2 weights, install the pinned extra: pip install -e '.[ml]' "
                "(tabpfn>=2.0,<2.1 and scikit-learn<1.8). "
                "If you intentionally installed tabpfn >= 2.1 / 10.x, export your own TABPFN_TOKEN."
            ) from exc
        raise


def _default_seed_csv() -> Path:
    return Path(__file__).resolve().parents[3] / "data" / "ticket_history_seed.csv"


_FIX_TERMS = ("error", "dump", "broken", "fail", "missing", "wrong", "crash", "bug", "zpay", "st22")
_BUILD_TERMS = ("new", "create", "add", "build", "requirement", "enhance", "extend", "feature", "cds", "badi")
_CODE_TERMS = ("zcl_", "zrep_", "abap", "class", "report", "method", "unit test", "atc", "program")
_EXT_TERMS = ("cds", "ddls", "bdef", "rap", "badi", "extension", "zi_", "zc_", "fiori", "odata")
_CFG_TERMS = ("obb8", "sm30", "spro", "t052", "payment term", "customizing", "view", "config", "ob52")
_TCODE_RE = re.compile(r"\b(?:OBB8|FB60|VA01|MM01|BP|SM30|SE38|SE80|SE24|ST22|ME21N)\b", re.IGNORECASE)
_ABAP_OBJ_RE = re.compile(r"\b(?:ZCL|YCL|ZREP|YREP|ZI|ZC|ZIF)_[A-Z0-9_]+\b", re.IGNORECASE)


def _featurize_ticket(title: str, description: str, module: str = "", priority: str = "medium") -> list[float]:
    text = f"{title} {description}".lower()
    mod = module.strip().upper()
    pri = {"low": 0.0, "medium": 1.0, "high": 2.0, "critical": 3.0}.get(priority.strip().lower(), 1.0)
    return [
        float(sum(1 for t in _FIX_TERMS if t in text)),
        float(sum(1 for t in _BUILD_TERMS if t in text)),
        float(sum(1 for t in _CODE_TERMS if t in text)),
        float(sum(1 for t in _EXT_TERMS if t in text)),
        float(sum(1 for t in _CFG_TERMS if t in text)),
        float(len(_TCODE_RE.findall(text))),
        float(len(_ABAP_OBJ_RE.findall(text))),
        float(len(text.split())),
        1.0 if mod == "FI" else 0.0,
        1.0 if mod == "SD" else 0.0,
        1.0 if mod == "MM" else 0.0,
        1.0 if mod == "ABAP" else 0.0,
        pri,
    ]


def _is_odata_scalar_key(key: str, val: Any) -> bool:
    """Ignore OData metadata and deferred navigation stubs when scoring record completeness."""
    if key.startswith("_") or key.startswith("__"):
        return False
    if isinstance(val, dict) and "__deferred" in val:
        return False
    return True


def _is_empty_val(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, str):
        return not val.strip()
    if isinstance(val, dict) and "__deferred" in val:
        return True
    return False


def _featurize_master_record(
    record: dict[str, Any],
    all_keys: list[str],
    key_fill_rates: dict[str, float],
    *,
    entity_row_count: int = 1,
    entity_median_fill: float = 0.5,
) -> tuple[list[float], list[str]]:
    """Extract numeric quality features and deterministic rule flags for one master-data record."""
    issues: list[str] = []
    non_empty = 0
    str_lengths: list[int] = []
    numeric_fields = 0
    rare_blank_count = 0
    unmasked_email = 0

    for k in all_keys:
        val = record.get(k)
        if _is_empty_val(val):
            if entity_row_count >= 3 and key_fill_rates.get(k, 0.0) >= 0.9:
                rare_blank_count += 1
                issues.append(f"missing_common_field:{k}")
        else:
            non_empty += 1
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                numeric_fields += 1
            else:
                s = str(val)
                str_lengths.append(len(s))
                if "@" in s and "[REDACTED_EMAIL]" not in s:
                    unmasked_email += 1
                    issues.append(f"unmasked_email:{k}")

    total_keys = max(len(all_keys), 1)
    fill_ratio = non_empty / total_keys
    avg_len = (sum(str_lengths) / len(str_lengths)) if str_lengths else 0.0
    max_len = float(max(str_lengths)) if str_lengths else 0.0

    # Flag sparse_record only when substantially sparser than this entity's observed median.
    sparse_cutoff = min(0.25, max(0.05, entity_median_fill * 0.5))
    if fill_ratio < sparse_cutoff:
        issues.append("sparse_record")

    feats = [
        fill_ratio,
        float(non_empty),
        float(rare_blank_count),
        avg_len,
        max_len,
        float(numeric_fields),
        float(unmasked_email),
    ]
    return feats, issues


def screen_master_data(
    dataset_path_or_records: Path | str | list[dict[str, Any]],
    *,
    anomaly_threshold: float = 0.75,
    classifier_factory: Any = None,
) -> dict[str, Any]:
    """Screen replicated master-data records per entity for genuine anomalies using TabPFN.

    Accepts either a replicated JSON bundle path (from Hub replication) or a list of record dicts.
    """
    if classifier_factory is None:
        np, tabpfn_cls = _import_ml_deps()
    else:
        import numpy as np  # type: ignore[import-not-found]

        tabpfn_cls = classifier_factory

    by_entity: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    if isinstance(dataset_path_or_records, (str, Path)):
        raw = json.loads(Path(dataset_path_or_records).read_text(encoding="utf-8"))
        if isinstance(raw, dict) and "entities" in raw:
            for ent_name, rows in raw["entities"].items():
                for idx, row in enumerate(rows):
                    if isinstance(row, dict):
                        by_entity.setdefault(str(ent_name), []).append((idx, row))
        elif isinstance(raw, list):
            for idx, row in enumerate(raw):
                if isinstance(row, dict):
                    ent = str(row.get("_entity", "record"))
                    by_entity.setdefault(ent, []).append((idx, row))
    else:
        for idx, row in enumerate(dataset_path_or_records):
            ent = str(row.get("_entity", "record"))
            by_entity.setdefault(ent, []).append((idx, row))

    total_records = sum(len(rows) for rows in by_entity.values())
    if total_records == 0:
        return {
            "status": "ok",
            "model": "TabPFNClassifier",
            "total_records": 0,
            "flagged_count": 0,
            "anomaly_threshold": anomaly_threshold,
            "flagged": [],
        }

    flagged: list[dict[str, Any]] = []
    model_name = "TabPFNClassifier"

    for entity, ent_rows in by_entity.items():
        # Compute schema keys & fill rates WITHIN this entity only (never across heterogeneous entities).
        all_keys = sorted(
            {
                k
                for _, rec in ent_rows
                for k, v in rec.items()
                if _is_odata_scalar_key(k, v)
            }
        )
        if not all_keys:
            continue
        key_fill_rates = {
            k: sum(1 for _, rec in ent_rows if not _is_empty_val(rec.get(k))) / len(ent_rows)
            for k in all_keys
        }
        raw_fill_ratios = [
            sum(1 for k in all_keys if not _is_empty_val(rec.get(k))) / max(len(all_keys), 1)
            for _, rec in ent_rows
        ]
        entity_median_fill = float(np.median(raw_fill_ratios))

        feature_rows: list[list[float]] = []
        rule_issues_list: list[list[str]] = []
        for _, rec in ent_rows:
            feats, issues = _featurize_master_record(
                rec,
                all_keys,
                key_fill_rates,
                entity_row_count=len(ent_rows),
                entity_median_fill=entity_median_fill,
            )
            feature_rows.append(feats)
            rule_issues_list.append(issues)

        x_real = np.asarray(feature_rows, dtype=float)
        # Anchor clean distribution on observed clean rows (or entity median) with realistic variance.
        clean_indices = [i for i, iss in enumerate(rule_issues_list) if not iss]
        base_clean = x_real[clean_indices] if clean_indices else x_real
        med = np.median(base_clean, axis=0)
        std = np.std(base_clean, axis=0) + 1e-3
        rng = np.random.default_rng(42)
        n_ref = max(12, len(ent_rows) * 2)
        x_clean = med + rng.normal(0.0, 0.25, size=(n_ref, x_real.shape[1])) * std
        x_clean[:, 0] = np.clip(x_clean[:, 0], max(0.05, med[0] * 0.65), 1.0)
        x_clean[:, 2] = 0.0  # rare_blank_count = 0
        x_clean[:, 6] = 0.0  # unmasked_email = 0

        x_corrupt = med.copy() + rng.normal(0.0, 0.3, size=(n_ref, x_real.shape[1])) * std
        x_corrupt[:, 0] = np.clip(med[0] * 0.2, 0.0, 0.15)  # severe sparsity
        x_corrupt[:, 2] = rng.integers(3, 8, size=n_ref).astype(float)  # multiple missing required fields
        x_corrupt[:, 6] = rng.integers(1, 3, size=n_ref).astype(float)  # unmasked PII email

        x_train = np.vstack([x_clean, x_corrupt])
        y_train = np.asarray([0] * n_ref + [1] * n_ref, dtype=int)

        clf = _invoke_tabpfn(tabpfn_cls)
        model_name = getattr(clf.__class__, "__name__", "TabPFNClassifier")
        _invoke_tabpfn(clf.fit, x_train, y_train)
        probs = _invoke_tabpfn(clf.predict_proba, x_real)[:, 1]

        for (idx, _), prob, issues in zip(ent_rows, probs, rule_issues_list, strict=True):
            score = float(prob)
            if score >= anomaly_threshold or issues:
                flagged.append(
                    {
                        "entity": entity,
                        "record_index": idx,
                        "anomaly_score": round(score, 4),
                        "issues": issues or ["statistical_outlier"],
                    }
                )

    return {
        "status": "ok",
        "model": model_name,
        "total_records": total_records,
        "flagged_count": len(flagged),
        "anomaly_threshold": anomaly_threshold,
        "flagged": flagged,
    }


def _load_ticket_csv(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def triage_work_item(
    title: str,
    description: str,
    *,
    module: str = "FI",
    priority: str = "medium",
    history_csv: Path | str | None = None,
    classifier_factory: Any = None,
) -> dict[str, Any]:
    """Classify a work item (fix vs build, and area config vs code vs extension) with TabPFN
    and return a held-out accuracy report on the ticket history CSV.
    """
    if classifier_factory is None:
        np, tabpfn_cls = _import_ml_deps()
    else:
        import numpy as np  # type: ignore[import-not-found]

        tabpfn_cls = classifier_factory

    csv_path = Path(history_csv) if history_csv else _default_seed_csv()
    rows = _load_ticket_csv(csv_path)
    if len(rows) < 10:
        raise ValueError(f"Ticket history CSV {csv_path} needs at least 10 rows (found {len(rows)}).")

    x_all = np.asarray(
        [
            _featurize_ticket(
                r["title"], r["description"], r.get("module", ""), r.get("priority", "medium")
            )
            for r in rows
        ],
        dtype=float,
    )
    y_type_all = np.asarray([r["work_type"].strip().lower() for r in rows])
    y_area_all = np.asarray([r["area"].strip().lower() for r in rows])

    # Deterministic 75/25 stratified-like holdout split (every 4th row held out).
    test_mask = np.arange(len(rows)) % 4 == 0
    train_mask = ~test_mask

    type_eval_clf = _invoke_tabpfn(tabpfn_cls)
    _invoke_tabpfn(type_eval_clf.fit, x_all[train_mask], y_type_all[train_mask])
    type_holdout_preds = _invoke_tabpfn(type_eval_clf.predict, x_all[test_mask])
    type_acc = float(np.mean(type_holdout_preds == y_type_all[test_mask]))

    area_eval_clf = _invoke_tabpfn(tabpfn_cls)
    _invoke_tabpfn(area_eval_clf.fit, x_all[train_mask], y_area_all[train_mask])
    area_holdout_preds = _invoke_tabpfn(area_eval_clf.predict, x_all[test_mask])
    area_acc = float(np.mean(area_holdout_preds == y_area_all[test_mask]))

    # Fit on full history for the live prediction.
    type_clf = _invoke_tabpfn(tabpfn_cls)
    _invoke_tabpfn(type_clf.fit, x_all, y_type_all)
    area_clf = _invoke_tabpfn(tabpfn_cls)
    _invoke_tabpfn(area_clf.fit, x_all, y_area_all)

    x_query = np.asarray([_featurize_ticket(title, description, module, priority)], dtype=float)
    pred_type = str(_invoke_tabpfn(type_clf.predict, x_query)[0])
    type_probs = {
        str(cls): round(float(p), 4)
        for cls, p in zip(type_clf.classes_, _invoke_tabpfn(type_clf.predict_proba, x_query)[0], strict=True)
    }
    pred_area = str(_invoke_tabpfn(area_clf.predict, x_query)[0])
    area_probs = {
        str(cls): round(float(p), 4)
        for cls, p in zip(area_clf.classes_, _invoke_tabpfn(area_clf.predict_proba, x_query)[0], strict=True)
    }

    return {
        "status": "ok",
        "model": getattr(type_clf.__class__, "__name__", "TabPFNClassifier"),
        "prediction": {
            "work_type": pred_type,
            "work_type_probabilities": type_probs,
            "area": pred_area,
            "area_probabilities": area_probs,
        },
        "holdout_report": {
            "history_csv": str(csv_path),
            "total_rows": len(rows),
            "train_rows": int(np.sum(train_mask)),
            "test_rows": int(np.sum(test_mask)),
            "work_type_accuracy": round(type_acc, 4),
            "area_accuracy": round(area_acc, 4),
        },
    }
