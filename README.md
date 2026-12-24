# daily-subs

Personal subscription files, updated automatically.

- `clash.yaml` / `loon.txt`: daily pack, tested and updated every morning
  (Asia/Taipei) by GitHub Actions (`.github/workflows/daily.yml`) from the
  public sources in `sources.txt`. `status.json` records the latest run's
  date and counts. If a run finds fewer than 20 usable nodes, the previous
  files are kept and only `status.json` is updated.
- `clash-elite.yaml` / `loon-elite.txt`: weekly elite pack, curated and
  updated weekly. The daily workflow never touches these files.

Public free nodes only: operator unknown, may stop working at any time.
Do not use them for important accounts.
