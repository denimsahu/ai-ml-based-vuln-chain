# Frontend — Flutter Application

Flutter-based UI for penetration testers to input vulnerability data, run pairwise analysis, and visualize attack graphs.

## Features (Planned)

1. **Vulnerability Form** — Enter all 11 fields per vulnerability (9 CVSS v3.1 sub-metrics + exposes_session + input_type)
2. **Vulnerability List** — Manage added vulnerabilities
3. **Pair Analysis** — Select two vulns, get chainability prediction with probability
4. **Attack Graph** — Visualize multi-step attack paths (Top Paths + Longest Paths)

## Setup

```bash
cd frontend
flutter pub get
flutter run
```

> **Note:** This directory will be initialized with a Flutter project. See `docs/PROJECT_HANDOFF.md` for UI specifications.
