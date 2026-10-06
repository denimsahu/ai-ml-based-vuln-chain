# Frontend — Flutter Application (VulnChain)

Flutter UI for penetration testers to enter vulnerability data, run pairwise chainability analysis, and view ranked attack paths from the Django backend.

## Features

1. **Vulnerability inventory** (`/`) — list of added vulnerabilities with CVSS pills, edit/delete (with undo), and the global **Same Target** switch that is sent with every request.
2. **Add / edit form** (`/add-vulnerability`, `/edit-vulnerability`) — all 11 fields: type, 8 CVSS v3.1 sub-metrics, `exposes_session` switch and `input_type`. Every dropdown must be chosen explicitly; nothing is prefilled for a new entry.
3. **Pair analysis** (`/pair-analysis`) — pick a source and a target vulnerability, call `POST /api/predict-pair/`, see CHAINABLE / NOT CHAINABLE with the model's probability.
4. **Attack graph** (`/attack-graph`) — calls `POST /api/build-attack-graph/` on the whole inventory, shows graph stats and two tabs: **Top Paths** (by score) and **Longest Paths** (by hop count). Node chips are clickable and open a details dialog.

The inventory and the Same Target flag persist on the device via `shared_preferences`, so they survive restarts.

## Architecture

Clean architecture per feature with BLoC state management:

```
lib/
├── main.dart                          ← DI init, MultiBlocProvider, MaterialApp.router
├── core/
│   ├── api/        api_client.dart    ← http wrapper: JSON encode/decode, DRF error flattening
│   │               api_config.dart    ← base URL per platform (see below)
│   ├── constants/  app_strings, app_errors, vuln_constants (dropdown vocab — must match backend)
│   ├── di/         injection_container.dart  ← get_it registrations
│   ├── error/      exceptions.dart
│   ├── router/     app_router.dart    ← go_router routes
│   ├── theme/      app_theme.dart     ← dark cyber theme
│   └── widgets/    app_top_bar, responsive_layout
└── features/
    ├── vulnerability/   data (local storage) · domain (entity) · presentation (bloc, pages, widgets)
    ├── pair_analysis/   data (remote) · domain (entity, repo, usecase) · presentation (bloc, page, result card)
    └── attack_graph/    data (remote) · domain (entities, repo, usecase) · presentation (bloc, page, cards)
```

Packages: `flutter_bloc`, `equatable`, `go_router`, `get_it`, `fpdart` (`Either<String, T>` from repositories), `http`, `shared_preferences`, `uuid` (client-side vulnerability IDs).

## Backend URL

`lib/core/api/api_config.dart` picks the host automatically:

| Platform                 | Base URL                      |
| ------------------------ | ----------------------------- |
| Windows / macOS / Linux / web | `http://127.0.0.1:8000/api` |
| Android emulator         | `http://10.0.2.2:8000/api`    |

For a physical device, replace the host with your machine's LAN IP. The Android manifest already allows cleartext HTTP for local development.

## Setup

Start the backend first (see `backend/README.md`), then:

```bash
cd frontend
flutter pub get
flutter run -d windows        # or -d chrome, or an Android emulator
flutter analyze               # static analysis (clean)
```

> `test/widget_test.dart` is Flutter's default counter smoke test and has been left untouched. It does not exercise this app.
