# Quarantine list for tests/run-node-tests.js.
# Format for active entries: "<filename> — <reason>" (one per line). A quarantined test is still run:
# it must keep failing (a quarantined test that passes is reported as STALE and fails the run),
# and every entry must name an existing tests/*.test.js file (otherwise UNKNOWN QUARANTINE ENTRY).
# No tests are quarantined.
