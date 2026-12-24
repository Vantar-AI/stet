#!/bin/sh
# prepublishOnly: the whole suite, unless the release workflow says that this very commit has passed it in the same run
# (STET_TESTED_COMMIT, set in the job that needs all the test parts).
if [ -n "$STET_TESTED_COMMIT" ] && [ "$STET_TESTED_COMMIT" = "$(git rev-parse HEAD)" ] && [ -z "$(git status --porcelain)" ]; then
  echo "tests: $STET_TESTED_COMMIT has passed them in this run"
else
  bun test
fi
