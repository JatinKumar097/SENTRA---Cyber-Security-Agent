"""ML classifier for URL/domain features (scikit-learn)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer

from core.config import Config


def _features(urls: list[str]) -> np.ndarray:
    """Hand-crafted numeric features + TF-IDF on host tokens."""
    feats = []
    for u in urls:
        from analysis.url_reputation import score_url
        s, _ = score_url(u)
        feats.append([s, len(u), u.count("."), u.count("/"), int("https" not in u)])
    return np.array(feats, dtype=float)


class URLClassifier:
    def __init__(self, config: Config | None = None):
        self.config = config or Config()
        self.model_path = Path(self.config.models_dir) / "url_rf.joblib"
        self._model = None
        self._load()

    def _load(self) -> None:
        if self.model_path.exists():
            try:
                self._model = joblib.load(self.model_path)
            except Exception:
                self._model = None

    def is_ready(self) -> bool:
        return self._model is not None

    def predict(self, url: str) -> tuple[float, str]:
        """Return (probability_malicious, label). Falls back to heuristic if no model.

        Guards against a stale model that only saw one class (single-element
        proba): we never trust it to override a healthy heuristic unless it
        has a real two-class probability distribution.
        """
        if self._model is None:
            from analysis.url_reputation import score_url
            s, _ = score_url(url)
            return s, "heuristic-fallback"
        try:
            x = _features([url])
            proba = self._model.predict_proba(x)[0]
            classes = list(self._model.classes_)
            # If the model saw only one class it cannot rank malicious-vs-clean;
            # fall back to the heuristic instead of guessing from a 1-element array.
            if len(classes) < 2:
                from analysis.url_reputation import score_url
                s, _ = score_url(url)
                return s, "heuristic-fallback"
            # Map the malicious class (usually label 1) to its probability.
            mal_idx = classes.index(1) if 1 in classes else len(classes) - 1
            p = float(proba[mal_idx])
            return p, "ml"
        except Exception:
            from analysis.url_reputation import score_url
            s, _ = score_url(url)
            return s, "heuristic-fallback"

    def train(self, urls: list[str], labels: list[int]) -> None:
        x = _features(urls)
        clf = RandomForestClassifier(n_estimators=100, random_state=42)
        clf.fit(x, labels)
        self.config.ensure_dirs()
        joblib.dump(clf, self.model_path)
        self._model = clf
