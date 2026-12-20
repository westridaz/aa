# C8-R2 investigation material

`FINDINGS.md` (confirmed causes and the approved corrections) and `budget.py` (analytic timing budget) stay here.
`c8r2_repro_test.go.txt` is the ORIGINAL reproduction of the defects against the pre-correction agent (kept as .txt; it needs the older code to fail).
The deterministic reproductions were moved into the normal suites with the corrections:
- agent: `agent/internal/unboundadopt/apply_detach_test.go` (disconnect with completion, disconnect with verified rollback, deadline expiry, failed rollback, terminal-record persistence failure, attempt identity);
- manager: `backend/tests/test_c3_unbound_adopt.py` (section "C8-R2": recovery of adopted_fragment/rolled_back/drifted, stale/foreign/old-agent record rejection, never resent).
