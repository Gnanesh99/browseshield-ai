# Sample apps for the Audit tests

Small apps written for testing. `express_react` and `flask_django` are **vulnerable on
purpose**: never run or deploy them. `clean` has look-alikes that should not be flagged.

- Fake secrets are written as `{{NAME}}` and filled in when the tests run, so no
  secret-looking value is in the repository.
- Files ending in `.sample` lose that ending when the tests build the ZIP. This keeps
  dependency alerts on this repository quiet.
- `expected.json` was written before the first scan. `expect` is what we thought would
  happen: `found` or `missed`. The line is the first one that contains `contains`.
