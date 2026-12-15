# Eye Horus — 2.0.0 RC8 (candidate)

C++17, original netmonitor target names retained for backward compatibility. Use an authorized isolated lab. No real-device credentials or operational data are bundled. The new diagnostic module evaluates supplied, fresh observations only; it never contacts devices, does not infer confirmed root cause, and is not yet wired into the live polling/dashboard. Thresholds (5% loss, 150 ms RTT, 85% utilization, 90% CPU) are demonstration defaults, not vendor limits or production acceptance criteria.

## Changes
- Fixed-rate monotonic scheduler: skips missed slots, counts them, never overlaps callbacks; still cannot interrupt a blocked callback or guarantee polling deadlines.
- Structured SNMP history query status; legacy vector API retained. CLI: 0 data, 1 invalid request, 2 unavailable/read failure, 3 no samples. Empty history is distinct from failure. SQLite query still uses existing journal and IPv4 validation.
- Diagnostic rules and in-memory incident state machine (separate C++ library and offline CLI). Incident persistence, RBAC and live incident correlation not implemented.
- CMake install and CPack ZIP/TGZ. Package is not a standalone installer; system SDK/runtime libraries must be available. Do not distribute without dependency and license checks.

## Offline diagnostic example (synthetic)
`eye_horus_check --diagnose 10 160 90 15` (loss %, latency ms, link utilization %, CPU %). Use `NA` for unknown input. Findings are hypotheses; absence of a finding is not proof of health.

## Test scope
See kit evidence. Linux native subset only; full RC7 checkout, MSVC, macOS, UI and live SNMP not verified. Use Git and CMake/CTest/CPack; no Python runtime or build scripts required.
