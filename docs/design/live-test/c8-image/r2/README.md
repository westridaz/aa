# C8-R2 reproductions (not part of the 2,914-event regression inventory)

The Go reproduction is kept as a `.txt` file so that `agent/` stays byte-identical to the stamped agent tree (`b2c28a3d62f6…`); a new file under
`agent/` would change the agent identity and break the image stamp rule. To run it locally, copy it into the package, run, and remove it:

    cp docs/design/live-test/c8-image/r2/c8r2_repro_test.go.txt agent/internal/unboundadopt/c8r2_repro_test.go
    cd agent && go test -tags c8r2 ./internal/unboundadopt/ -run C8R2 -v ; rm internal/unboundadopt/c8r2_repro_test.go

Manager (run from backend/; the repository's test fixtures are reused, nothing under backend/ changes):

    cd backend && python -m pytest -p tests.conftest ../docs/design/live-test/c8-image/r2/test_r2_outcome.py -q -p no:cacheprovider --rootdir=.

`budget.py` prints the analytic worst-case timing budget. All of these state the DESIRED behaviour; tests named ...Defect fail on the current
implementation (results in `FINDINGS.md`), controls and characterisations pass.
