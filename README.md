# APT Detection Using Hidden Markov Models & Sequential ML

> **Published research accepted at UC Berkeley conference (2025) · Second paper under review at IEEE Access**

---

## What Problem Does This Solve?

Advanced Persistent Threats (APTs) are long-running, stealthy cyberattacks that evade traditional rule-based detection systems because they unfold slowly over time, sometimes months. This project applies **Hidden Markov Models (HMMs) and sequential machine learning** to model the temporal structure of APT attack sequences, enabling detection of attacks that signature-based systems miss entirely.

---

## Research Highlights

| Metric | Result |
|---|---|
| Pipeline runtime | Reduced from **24+ hours → 3 hours** (87.5% faster) |
| Peak RAM usage | Reduced from **500 GB → 150 GB** (70% reduction) |
| Synthetic attack sequences generated | **Hundreds of millions** for training and evaluation |
| Publication | Accepted at **UC Berkeley conference (2025)** |
| Second paper | Submitted to **IEEE Access** (under review) |

---

## Architecture

```
Raw APT Log Data
        │
        ▼
┌───────────────────┐
│  Data Processing  │  ← Profiled & rewritten scripts
│  Pipeline         │    (24hrs → 3hrs, 500GB → 150GB RAM)
└───────────────────┘
        │
        ▼
┌───────────────────┐
│  Synthetic APT    │  ← Python pipeline generating
│  Sequence         │    hundreds of millions of
│  Generator        │    attack combinations
└───────────────────┘
        │
        ▼
┌───────────────────┐
│  Feature          │  ← Sequential pattern encoding
│  Engineering      │    for temporal ML models
└───────────────────┘
        │
        ▼
┌───────────────────────────────────┐
│         Model Training            │
│                                   │
│  Hidden Markov Models (HMM)       │
│  Sequential ML Classifiers        │
└───────────────────────────────────┘
        │
        ▼
┌───────────────────┐
│  Evaluation       │  ← Accuracy, Precision, Recall,
│  & Metrics        │    F1, AUC-ROC
└───────────────────┘
```

---

## Tech Stack

**Python** | **Hidden Markov Models (HMM)** | **Sequential ML** | **Pandas / NumPy** | **Scikit-learn** | **Synthetic data generation** | **Profiling tools** 
---

---

## About the Researcher

**Saugat Thapa Chhetri** 

- 🔗 [LinkedIn](https://linkedin.com/in/saugatsaugat)
- 🐙 [GitHub](https://github.com/saugatsaugat)
- 📧 saugat.thapa.dev@gmail.com

---

*This research was conducted as part of the Data Science Research Program at Texas Southern University, Houston, TX.*
