"""Loads the model made by scripts/train_model.py, if there is one."""
import logging
from functools import lru_cache
from pathlib import Path

from .features import url_features

log = logging.getLogger(__name__)


@lru_cache(maxsize=2)
def _load(path):
    try:
        import joblib
        # Only load model files you trained yourself: joblib can execute code.
        return joblib.load(path)
    except Exception:
        log.exception("Could not load model at %s", path)
        return None


def phishing_probability(parsed, model_path):
    """Probability 0..1, or None when no model is available."""
    if not model_path or not Path(model_path).is_file():
        return None
    model = _load(str(model_path))
    if model is None:
        return None
    return float(model.predict_proba([url_features(parsed)])[0][1])
