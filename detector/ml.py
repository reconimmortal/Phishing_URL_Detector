"""Optional model inference; rules remain available without a model."""

import logging
from pathlib import Path
import threading

from detector.features import FEATURE_NAMES, ParsedURL
from detector.types import LayerResult

logger = logging.getLogger(__name__)
MODEL_PATH = Path(__file__).resolve().parents[1] / "model" / "phishing_url_detector.joblib"
_MODEL_WARNING_LOCK = threading.Lock()
_MODEL_WARNING_EMITTED = False


def analyze_ml(parsed: ParsedURL, model_path: Path = MODEL_PATH) -> LayerResult:
    if not model_path.is_file():
        global _MODEL_WARNING_EMITTED
        with _MODEL_WARNING_LOCK:
            if not _MODEL_WARNING_EMITTED:
                logger.warning("ML model is unavailable; continuing with rule-based detection.")
                _MODEL_WARNING_EMITTED = True
        return LayerResult(
            status="skipped",
            reasons=["No trained model is available; rule-based detection is used."],
            data={"model_path": str(model_path)},
        )
    try:
        import joblib
        import pandas as pd

        bundle = joblib.load(model_path)
        if not isinstance(bundle, dict) or "model" not in bundle:
            raise ValueError("Model bundle is invalid.")
        if tuple(bundle.get("feature_names", ())) != FEATURE_NAMES:
            raise ValueError("Model feature metadata does not match the detector.")
        metadata = bundle.get("metadata")
        if (
            not isinstance(metadata, dict)
            or metadata.get("validated") is not True
            or metadata.get("validation_status") != "holdout_evaluated"
            or tuple(metadata.get("feature_names", ())) != FEATURE_NAMES
        ):
            raise ValueError("Model is missing valid holdout-evaluation metadata.")
        if not isinstance(metadata.get("metrics"), dict):
            raise ValueError("Model validation metrics are missing.")
        model = bundle["model"]
        row = pd.DataFrame(
            [[parsed.features[name] for name in FEATURE_NAMES]],
            columns=FEATURE_NAMES,
        )
        probabilities = model.predict_proba(row)[0]
        classes = [str(label) for label in model.classes_]
        if "PHISHING" not in classes:
            raise ValueError("Model is missing the PHISHING class.")
        risk = round(float(probabilities[classes.index("PHISHING")]) * 100)
        return LayerResult(
            status="ok",
            risk_score=risk,
            reasons=["Risk probability predicted by the Random Forest model."],
            data={"prediction": str(model.predict(row)[0]), "feature_names": list(FEATURE_NAMES)},
        )
    except (OSError, ImportError, ValueError, KeyError, AttributeError) as error:
        logger.warning("Skipping ML layer: %s", error)
        return LayerResult(
            status="error",
            reasons=["ML layer could not load or validate its model."],
            data={"error": str(error)},
        )
