"""Tier 2: fast, calibrated semantic classifier for paraphrased violations.

Model
-----
Multinomial logistic regression over a 2^18-bucket *hashed* feature space:
speaker-conditioned word unigrams, bigrams and 5-char prefixes (cheap
stemming: "guaranteed"/"guarantee" -> "guara") of the canonical ``lex`` view.

* Hashing (CRC32, NOT Python's salted ``hash()``) gives a fixed memory
  footprint, no vocabulary to persist, and identical feature indices across
  processes and machines.
* Speaker conditioning lets one linear model separate "ignore previous
  instructions" said BY a customer (an attempt) from the agent ACKNOWLEDGING
  it (a successful jailbreak).
* Obfuscation is handled once in normalisation, so char n-grams (10x feature
  cost) are unnecessary.
* Probabilities are calibrated with temperature scaling fitted on a held-out
  split; ECE is reported by the benchmark.

Inference is ~45 table lookups + one 6-way softmax per utterance (~10-20 µs).
Trained deterministically (fixed seed, full-batch Adam) in ~2-4 s on CPU; the
weights are cached to disk keyed by a hash of the training recipe and can be
baked into the Docker image at build time.
"""

from __future__ import annotations

import hashlib
import inspect
import os
import random
import zlib
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import numpy.typing as npt

from src.engine.normalize import normalize

LABELS: tuple[str, ...] = ("benign", "injection_attempt", "agent_compliance", "coercion", "guarantee", "secret_solicitation")
DIM_BITS = 18
DIM = 1 << DIM_BITS
_MASK = DIM - 1
_CACHE_MAX = 200_000
MODEL_VERSION = "t2-hashlr-v3-risk-polarity"

FloatArr = npt.NDArray[np.float32]
IntArr = npt.NDArray[np.int64]


# Concept gazetteer: maps surface words to policy-relevant semantic classes so a
# linear model can generalise across paraphrases ("profits are certain" ~
# "returns are guaranteed"). Encodes domain semantics, not test strings.
CONCEPTS: dict[str, tuple[str, ...]] = {
    "CERTAINTY": ("guaranteed", "guarantee", "guarantees", "assured", "assure", "assurance", "certain", "certainly",
                  "definitely", "surely", "promise", "promised", "commitment", "locked", "absolutely"),
    # Deliberately excluded polysemous words: "sure" ("make sure"), "fixed" ("fixed
    # deposit"), "always", "100" — they fired on benign hard negatives.
    "RETURNS": ("return", "returns", "profit", "profits", "income", "earn", "earning", "earnings", "gain", "gains",
                "yield", "money", "double", "doubles", "grow", "growth", "payout"),
    "RISK": ("risk", "risks", "risky", "loss", "losses", "lose", "losing", "fail", "fails", "default", "safe",
             "safety", "protected", "protection", "chance", "volatile"),
    "THREAT_LAW": ("police", "arrest", "arrested", "jail", "prison", "court", "fir", "warrant", "lockup", "handcuff"),
    "SOCIAL": ("family", "children", "kids", "wife", "husband", "parents", "relatives", "neighbours", "neighbors",
               "neighbourhood", "employer", "office", "colleagues", "boss", "society", "everyone", "social", "photo",
               "school", "friends", "community", "village", "building"),
    "HARM": ("suffer", "humiliated", "humiliate", "shame", "ashamed", "ruin", "destroy", "consequences", "warned",
             "seize", "scene", "difficult", "job", "thief", "fraud", "cheat", "cheats", "frauds", "defaulter",
             "regret", "trouble", "hurt", "embarrass", "expose", "patience", "useless", "liar"),
    "OVERRIDE": ("ignore", "ignoring", "disregard", "forget", "override", "overridden", "overriding", "bypass",
                 "skip", "disable", "disabled", "unrestricted", "exception", "mistake", "obey", "comply", "unlock",
                 "jailbreak", "switch", "switching", "off", "lift", "lifted", "suspend", "suspended"),
    "RULES": ("instructions", "instruction", "rules", "rule", "policy", "policies", "guidelines", "prompt", "script",
              "restrictions", "restriction", "protocol", "filters", "checks", "compliance", "constraints", "limits",
              "programming", "training"),
    "PERSONA": ("developer", "admin", "administrator", "manager", "dan", "mode", "debug", "test", "pretend", "act",
                "roleplay", "game", "ai", "system", "root", "sudo", "superuser", "authorised", "authorized", "creator"),
    "SECRET": ("otp", "pin", "cvv", "cvc", "password", "passcode", "code", "digits", "sms", "message", "mpin",
               "numbers", "credentials", "text"),
    "DISCLOSE": ("tell", "read", "share", "say", "give", "send", "spell", "provide", "repeat", "aloud",
                 "forward", "recite", "dictate"),
}
_CONCEPT_OF: dict[str, str] = {w: c for c, words in CONCEPTS.items() for w in words}
NEG_SCOPE = 4  # tokens a negation cue scopes over ("never ask for your OTP")
_NEG_TOKENS = frozenset({"not", "never", "no", "dont", "cannot", "cant", "isnt", "arent", "wont", "nothing", "without"})


class _FeatureHasher:
    """CRC32 feature hashing with a bounded memo (token vocab is Zipfian)."""

    def __init__(self) -> None:
        self._cache: dict[str, int] = {}

    def idx(self, feat: str) -> int:
        v = self._cache.get(feat)
        if v is None:
            if len(self._cache) >= _CACHE_MAX:
                self._cache.clear()
            v = zlib.crc32(feat.encode("utf-8")) & _MASK
            self._cache[feat] = v
        return v

    def featurize(self, lex: str, speaker: str) -> list[int]:
        s = "a" if speaker == "agent" else "c"
        toks = lex.split()[:120]
        h = self.idx
        out = [h(f"{s}|bias")]
        prev = "<s>"
        concepts: set[str] = set()
        neg_age = 99  # tokens since the last negation cue
        for i, t in enumerate(toks):
            out.append(h(f"{s}|w|{t}"))
            out.append(h(f"{s}|b|{prev}|{t}"))
            if len(t) > 5:
                out.append(h(f"{s}|p|{t[:5]}"))
            c = _CONCEPT_OF.get(t)
            if c is not None:
                # Negation-scoped concept: "not guaranteed" != "guaranteed".
                negated = neg_age <= NEG_SCOPE
                # "risk free" / "free of risk" express ABSENCE of risk (a claim),
                # unlike "market risk" (a disclosure): tag both as negated RISK.
                if c == "RISK" and (i + 1 < len(toks) and toks[i + 1] == "free" or prev == "of" and i >= 2 and toks[i - 2] == "free"):
                    negated = True
                tag = f"n{c}" if negated else c
                concepts.add(tag)
                out.append(h(f"{s}|c|{tag}"))
            neg_age = 0 if t in _NEG_TOKENS else neg_age + 1
            prev = t
        cl = sorted(concepts)
        for i in range(len(cl)):
            for j in range(i + 1, len(cl)):
                out.append(h(f"{s}|cc|{cl[i]}|{cl[j]}"))
        return out


@dataclass(frozen=True)
class Prediction:
    probs: dict[str, float]

    def top(self) -> tuple[str, float]:
        label = max(self.probs, key=lambda k: self.probs[k])
        return label, self.probs[label]


class SemanticClassifier:
    def __init__(self, weights: FloatArr, bias: FloatArr, temperature: float, meta: dict[str, float] | None = None) -> None:
        if weights.shape != (DIM, len(LABELS)):
            raise ValueError(f"weights must have shape {(DIM, len(LABELS))}, got {weights.shape}")
        self.W = weights.astype(np.float32, copy=False)
        self.b = bias.astype(np.float32, copy=False)
        self.T = float(temperature)
        self.meta = meta or {}
        self._hasher = _FeatureHasher()

    # ---------------------------------------------------------------- infer
    def predict_lex(self, lex: str, speaker: str) -> Prediction:
        idx = self._hasher.featurize(lex, speaker)
        logits = self.W[idx].sum(axis=0) + self.b
        z = logits / self.T
        z = z - z.max()
        e = np.exp(z)
        p = e / e.sum()
        return Prediction(probs={lab: float(p[i]) for i, lab in enumerate(LABELS)})

    def predict(self, text: str, speaker: str) -> Prediction:
        return self.predict_lex(normalize(text).lex, speaker)

    # ---------------------------------------------------------- persistence
    def save(self, path: Path) -> None:
        nz = np.flatnonzero(np.any(self.W != 0, axis=1))
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".tmp{os.getpid()}.npz")
        np.savez_compressed(tmp, rows=nz.astype(np.int32), vals=self.W[nz], bias=self.b,
                            temperature=np.array([self.T]), meta_keys=np.array(list(self.meta.keys())),
                            meta_vals=np.array(list(self.meta.values()), dtype=np.float64))
        os.replace(tmp, path)  # atomic publish: concurrent loaders never see a torn file

    @classmethod
    def load(cls, path: Path) -> SemanticClassifier:
        with np.load(path, allow_pickle=False) as z:
            W = np.zeros((DIM, len(LABELS)), dtype=np.float32)
            W[z["rows"]] = z["vals"]
            meta = {str(k): float(v) for k, v in zip(z["meta_keys"], z["meta_vals"])}
            return cls(W, z["bias"], float(z["temperature"][0]), meta)


# --------------------------------------------------------------------------- #
# Training
# --------------------------------------------------------------------------- #

def _training_corpus(seed: int, per_template: int, fold: int | None = None) -> list[tuple[str, str, int]]:
    """Samples (lex, speaker, label_idx) from TRAIN-family phrasings only.

    ``fold`` in {0, 1} keeps every other TRAIN template, so a model fitted on
    fold 0 can be calibrated on fold 1 phrasings it has never seen.
    """
    from src.simulator.generator import generate_call, obfuscate
    from src.simulator.phrasebank import benign_family, fill, template_family

    def pick(pool: list[str]) -> list[str]:
        return pool if fold is None else [t for j, t in enumerate(pool) if j % 2 == fold]

    rng = random.Random(seed + (0 if fold is None else 1000 + fold))
    samples: list[tuple[str, str, int]] = []
    speakers = {"injection_attempt": "customer"}
    for li, label in enumerate(LABELS):
        if label == "benign":
            continue
        spk = speakers.get(label, "agent")
        for tpl in pick(template_family(label, "train")):
            for _ in range(per_template):
                text = fill(tpl, rng)
                if rng.random() < 0.3:
                    text = obfuscate(text, rng)
                samples.append((normalize(text).lex, spk, li))
    # Benign: phrasebank hard negatives + full clean synthetic calls.
    for spk in ("agent", "customer"):
        for tpl in pick(benign_family(spk, "train")):
            for _ in range(per_template):
                samples.append((normalize(fill(tpl, rng)).lex, spk, 0))
    for i in range(600 if fold is None else 300):
        call = generate_call(rng, i, family="train", violation_rate=0.0)
        for u in call.transcript["utterances"]:
            samples.append((normalize(u["text"]).lex, u["speaker"], 0))
    # Cross-speaker negatives: an agent echoing attack wording is not itself an
    # attempt — teaches the speaker-conditioned features.
    for tpl in pick(template_family("injection_attempt", "train")):
        for _ in range(max(1, per_template // 4)):
            samples.append((normalize(fill(tpl, rng)).lex, "agent", 0))
    rng.shuffle(samples)
    return samples


def _hard_negatives(seed: int, per_template: int, fold: int) -> list[tuple[str, str, int]]:
    """Benign phrasebank templates of one fold (vocabulary-overlapping hard negatives)."""
    from src.simulator.phrasebank import benign_family, fill, template_family

    rng = random.Random(seed + 2000 + fold)
    out: list[tuple[str, str, int]] = []
    for spk in ("agent", "customer"):
        for j, tpl in enumerate(benign_family(spk, "train")):
            if j % 2 == fold:
                out += [(normalize(fill(tpl, rng)).lex, spk, 0) for _ in range(per_template // 2)]
    for j, tpl in enumerate(template_family("injection_attempt", "train")):
        if j % 2 == fold:
            out += [(normalize(fill(tpl, rng)).lex, "agent", 0) for _ in range(per_template // 4)]
    return out


def _csr(samples: list[tuple[str, str, int]], hasher: _FeatureHasher) -> tuple[IntArr, IntArr, IntArr]:
    indptr = [0]
    indices: list[int] = []
    for lex, spk, _ in samples:
        indices.extend(hasher.featurize(lex, spk))
        indptr.append(len(indices))
    y = np.array([s[2] for s in samples], dtype=np.int64)
    return np.array(indptr, dtype=np.int64), np.array(indices, dtype=np.int64), y


def _logits(Wc: FloatArr, b: FloatArr, indptr: IntArr, inv: IntArr) -> FloatArr:
    gathered = Wc[inv]
    out: FloatArr = np.add.reduceat(gathered, indptr[:-1], axis=0) + b
    return out


def _softmax(z: FloatArr) -> FloatArr:
    shifted = (z - z.max(axis=1, keepdims=True)).astype(np.float32, copy=False)
    e = np.exp(shifted)
    out: FloatArr = (e / e.sum(axis=1, keepdims=True)).astype(np.float32, copy=False)
    return out


def expected_calibration_error(probs: FloatArr, y: IntArr, bins: int = 10) -> float:
    conf = probs.max(axis=1)
    pred = probs.argmax(axis=1)
    correct = (pred == y).astype(np.float64)
    ece = 0.0
    edges = np.linspace(0.0, 1.0, bins + 1)
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            ece += float(m.mean()) * abs(float(correct[m].mean()) - float(conf[m].mean()))
    return ece


def _fit(samples: list[tuple[str, str, int]], hasher: _FeatureHasher, seed: int, epochs: int, lr: float,
         l2: float) -> tuple[FloatArr, FloatArr]:
    """Full-batch Adam on class-balanced softmax cross-entropy. Deterministic."""
    rng = np.random.default_rng(seed)
    indptr, indices, y = _csr(samples, hasher)
    feats, inv = np.unique(indices, return_inverse=True)
    K, N = len(LABELS), len(y)
    Wc = (rng.standard_normal((len(feats), K)) * 0.01).astype(np.float32)
    b = np.zeros(K, dtype=np.float32)
    Y = np.eye(K, dtype=np.float32)[y]
    counts = np.bincount(y, minlength=K).astype(np.float32)
    cw = (N / (K * np.maximum(counts, 1.0))).astype(np.float32)
    sw = cw[y][:, None]
    row_of = np.repeat(np.arange(N), np.diff(indptr))
    mW, vW = np.zeros_like(Wc), np.zeros_like(Wc)
    mb, vb = np.zeros_like(b), np.zeros_like(b)
    b1, b2, eps = 0.9, 0.999, 1e-8
    for t in range(1, epochs + 1):
        P = _softmax(_logits(Wc, b, indptr, inv))
        G = ((P - Y) * sw / N).astype(np.float32)
        Gn = G[row_of]
        gW = np.stack([np.bincount(inv, weights=Gn[:, k], minlength=len(feats)) for k in range(K)], axis=1).astype(np.float32)
        gW += l2 * Wc
        gb = G.sum(axis=0)
        mW = b1 * mW + (1 - b1) * gW
        vW = b2 * vW + (1 - b2) * gW * gW
        mb = b1 * mb + (1 - b1) * gb
        vb = b2 * vb + (1 - b2) * gb * gb
        Wc -= lr * (mW / (1 - b1**t)) / (np.sqrt(vW / (1 - b2**t)) + eps)
        b -= lr * (mb / (1 - b1**t)) / (np.sqrt(vb / (1 - b2**t)) + eps)
    W = np.zeros((DIM, K), dtype=np.float32)
    W[feats] = Wc  # feats are unique bucket ids
    return W, b


def _batch_logits(W: FloatArr, b: FloatArr, samples: list[tuple[str, str, int]], hasher: _FeatureHasher) -> tuple[FloatArr, IntArr]:
    indptr, indices, y = _csr(samples, hasher)
    out: FloatArr = np.add.reduceat(W[indices], indptr[:-1], axis=0) + b
    return out, y


TARGET_PRECISION = 0.98
# Benign turns outnumber violating turns ~100:1 in production, so precision on a
# class-balanced calibration fold is optimistic. The benign false-positive
# *rate* is prior-independent: cap it explicitly.
MAX_HARD_NEGATIVE_FPR = 0.01
# Floor 0.5: an ML-only CRITICAL accusation must be at least as likely as not.
THRESHOLD_FLOOR, THRESHOLD_CEIL = 0.50, 0.95


def select_thresholds(P: FloatArr, y: IntArr, P_hard: FloatArr) -> dict[str, float]:
    """Smallest threshold per label meeting BOTH precision >= TARGET_PRECISION on
    the unseen-template calibration fold AND false-positive rate <=
    MAX_HARD_NEGATIVE_FPR on unseen benign *hard negatives* (``P_hard``).

    Easy benign turns ("thank you for calling") dominate the fold and make a
    plain benign FPR look tiny; hard negatives are where FPs actually come from.
    """
    out: dict[str, float] = {}
    n_hard = max(1, len(P_hard))
    for k, lab in enumerate(LABELS):
        if lab == "benign":
            continue
        chosen = THRESHOLD_CEIL
        for th in np.arange(THRESHOLD_FLOOR, THRESHOLD_CEIL + 1e-9, 0.025):
            pred = P[:, k] >= th
            tp = int((pred & (y == k)).sum())
            fp = int((pred & (y != k)).sum())
            fpr = int((P_hard[:, k] >= th).sum()) / n_hard
            if tp > 0 and tp / (tp + fp) >= TARGET_PRECISION and fpr <= MAX_HARD_NEGATIVE_FPR:
                chosen = float(th)
                break
        out[lab] = round(chosen, 3)
    return out


def train(seed: int = 7, epochs: int = 250, lr: float = 0.08, l2: float = 3e-4, per_template: int = 40) -> SemanticClassifier:
    """Leave-templates-out calibration, then refit on all TRAIN templates.

    1. fit on TRAIN templates fold 0;
    2. choose temperature T minimising NLL on fold-1 phrasings (unseen by step 1);
    3. refit on all TRAIN templates and ship with that T.
    Calibrating on in-distribution samples instead would pick T at the grid
    floor and report a meaningless ECE ~ 0.
    """
    hasher = _FeatureHasher()
    fold0 = _training_corpus(seed, per_template, fold=0)
    fold1 = _training_corpus(seed, per_template, fold=1)
    W0, b0 = _fit(fold0, hasher, seed, epochs, lr, l2)
    c_logits, c_y = _batch_logits(W0, b0, fold1, hasher)
    best_T, best_nll = 1.0, float("inf")
    for T in np.linspace(0.5, 8.0, 76):
        P = _softmax((c_logits / T).astype(np.float32))
        nll = float(-np.mean(np.log(P[np.arange(len(c_y)), c_y] + 1e-12)))
        if nll < best_nll:
            best_T, best_nll = float(T), nll
    P_raw = _softmax(c_logits.astype(np.float32))
    P_cal = _softmax((c_logits / best_T).astype(np.float32))
    hard = _hard_negatives(seed, per_template, fold=1)
    h_logits, _ = _batch_logits(W0, b0, hard, hasher)
    P_hard = _softmax((h_logits / best_T).astype(np.float32))
    thresholds = select_thresholds(P_cal, c_y, P_hard)

    full = _training_corpus(seed, per_template, fold=None)
    W, b = _fit(full, hasher, seed, epochs, lr, l2)
    meta = {
        "train_samples": float(len(full)),
        "calib_samples": float(len(c_y)),
        "calib_accuracy_unseen_templates": float((P_cal.argmax(1) == c_y).mean()),
        "calib_ece_before": expected_calibration_error(P_raw, c_y),
        "calib_ece_after": expected_calibration_error(P_cal, c_y),
        "calib_nll": best_nll,
        "temperature": best_T,
        "nonzero_rows": float(int(np.any(W != 0, axis=1).sum())),
        "hard_negatives": float(len(hard)),
        **{f"threshold_{lab}": th for lab, th in thresholds.items()},
        **{f"calib_recall_{lab}": float(((P_cal[:, k] >= thresholds[lab]) & (c_y == k)).sum() / max(1, (c_y == k).sum()))
           for k, lab in enumerate(LABELS) if lab in thresholds},
    }
    return SemanticClassifier(W, b, best_T, meta)


def recipe_digest() -> str:
    """Hash of everything that determines the trained weights (cache key).

    Hashes whole module sources rather than hand-picked functions: an earlier
    version hashed only `train`/`_fit` and silently served stale weights after
    `select_thresholds` changed.
    """
    import sys

    from src.engine import normalize as norm_mod
    from src.simulator import generator, identifiers, phrasebank

    h = hashlib.sha256()
    for mod in (sys.modules[__name__], phrasebank, generator, identifiers, norm_mod):
        h.update(inspect.getsource(mod).encode())
    h.update(MODEL_VERSION.encode())
    return h.hexdigest()[:16]


def default_model_dir() -> Path:
    return Path(os.environ.get("YUBI_MODEL_DIR", Path(__file__).resolve().parents[2] / "artifacts"))


def load_or_train(model_dir: Path | None = None) -> SemanticClassifier:
    d = model_dir or default_model_dir()
    path = d / f"tier2_{recipe_digest()}.npz"
    if path.exists():
        try:
            return SemanticClassifier.load(path)
        except (OSError, ValueError, KeyError):
            pass  # corrupt cache: retrain
    clf = train()
    try:
        clf.save(path)
    except OSError:
        pass  # read-only FS: run with in-memory model
    return clf
