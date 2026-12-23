# Integration Test Framework

This directory contains the Integration Test framework for SPIRE. Integration
tests are run nightly, for each PR, and doing a release.

The suites are under `suites/`.

## Executing Test Suites

When the framework executes a test suite, it performs the following:

1. Creates a temporary directory.
1. Copies the contents of the test suite into the temporary directory.
1. Executes scripts that match the `??-*` pattern, ordered lexographically,
   where `??` is a "step number" (i.e. `00-setup`, `01-do-a-thing`).
1. The `teardown` script is executed. Note that the `teardown` script is
   **ALWAYS** executed when the test suite is torn down, independent of test
   suite success/failure. The `teardown` script **MUST** exist or the test will
   not be executed.
1. Temporary directory is removed.

In order for the test to pass, each step script must return a zero status code.

If a step script fails by exiting with a non-zero status code, the test suite
fails and execution moves immediately to the `teardown` script. Subsequent step
scripts are **NOT** executed.

## Adding a Test Suite

1. Create a new folder under `suites/`.
1. Add a `README.md` to the test suite. The README should contain high level details
   about what is being tested by the test suite.
1. Add step scripts (i.e. files matching the `??-*` pattern) that perform the
   requisite steps. These scripts will be executed in lexographic order.
1. Add a `teardown` script that cleans up after the test suite
1. Add the suite to [suite-weights](./suite-weights) with its approximate
   duration (see [Keeping CI Fast](#keeping-ci-fast)).

### Step Scripts

Step scripts are sourced into a subshell with `set -e -o pipefail` set. The
functions within [common](./common) are also sourced into the subshell and
are available for use within the step script.

The working directory of the step script is the temporary directory prepared
for the test suite.

The step script should exit with a non-zero status code if the step fails in
order to trigger test suite failure.

The following environment variables are available to the step scripts:

| Environment Variable | Description                                                                              |
|----------------------|------------------------------------------------------------------------------------------|
| `REPODIR`            | Path to the root of the git repository.                                                  |
| `ROOTDIR`            | Path to the root of the integration test directory (i.e. `${REPODIR}/test/integration` ) |

### Teardown Script

The `teardown` script should clean up anything set up by the step scripts (i.e.
stop docker containers, etc). It can also optionally log helpful information
when a test suite has failed to aid debuggability.

The working directory of the step script is the temporary directory prepared
for the test suite.

The following environment variables are available to the teardown script:

| Environment Variable | Description                                                                              |
|----------------------|------------------------------------------------------------------------------------------|
| `REPODIR`            | Path to the root of the git repository.                                                  |
| `ROOTDIR`            | Path to the root of the integration test directory (i.e. `${REPODIR}/test/integration` ) |
| `SUCCESS`            | If set, indicates the test suite was successful.                                         |

## Keeping CI Fast

A `PR Build` run takes as long as its slowest job. The container images are
built first, and then the suites run on a fixed number of runners per
architecture (`num_runners` in `.github/workflows/pr_build.yaml`). The slowest
runner decides when the run finishes, so the goal is that every runner carries
about the same amount of work and that no single suite takes longer than a
balanced runner would.

### How Suites Are Assigned to Runners

[split.sh](../../.github/workflows/scripts/split.sh) assigns the suites
heaviest first to the least loaded runner, using the approximate duration in
seconds listed for each suite in [suite-weights](./suite-weights). A suite that
is not listed is assumed to take 30 seconds. A wrong weight does not break
anything, but it leaves one runner with more work than the others and the
whole run waits for it.

### When Adding or Changing a Suite

- Add a line for a new suite to `suite-weights`, and update the line of a suite
  that became much slower or faster. The duration of a suite in a CI run is the
  time between its `running "<suite>" test suite...` and
  `"<suite>" test suite succeeded.` log lines in the `integration` job that ran
  it. Use the slower of the two architectures.
- Keep a suite well under the load of a balanced runner, which is the sum of
  all the weights divided by the number of runners. A suite that takes longer
  than that sets the duration of the whole run no matter how the others are
  assigned. Speed it up or split it into two suites instead.
- Run independent variants of a test at the same time when they spend their
  time waiting. The `run-concurrently` function in [common](./common) starts
  several commands, prints the output of each one when it finishes and fails
  if any of them failed. Give each variant its own host port, database or
  other resource so they do not interfere. The `datastore-*` suites test the
  database versions this way. The runners have four cores, so more
  concurrency does not always help. Running the tests of both SQL datastore
  implementations at the same time, on top of the database versions, made
  those suites slower than running one implementation after the other.
  Compare the duration of the suite in the CI run of the pull request with
  recent runs before keeping the change.
- Wait for a condition by polling for it with a short interval and an upper
  bound, never with a fixed `sleep`. When a test has to wait for an interval
  of the product, configure the shortest interval the product accepts.
- Keep database data in memory (`tmpfs` in `docker-compose.yaml`) when the
  test does not need it to survive a restart.
- Do not install packages or download tools while the suite runs. Use what the
  images already provide. Wrap the downloads that cannot be avoided, such as
  `docker compose pull`, in the `retry` function so that one slow or failed
  request does not fail the run.
- Go code compiled by a suite builds from a warm cache only for the packages
  listed for the integration runners in
  `.github/workflows/warm_caches.yaml`. A suite that compiles other packages
  spends about a minute compiling them on every run, so either avoid that or
  extend the list. The caches share the 10 GB budget of the repository.

### When Adding or Changing a CI Job

- Set up Go with the `.github/actions/setup-go` action, which restores the
  caches that the `Warm Caches` workflow saves from the `main` branch. A job
  that runs on a runner image or architecture that has no entry in
  `warm_caches.yaml` compiles everything from scratch.
- Jobs that later jobs depend on (`needs:`) add their whole duration to the
  run. Keep the work in them to what the dependent jobs need.
- After the change, compare the duration of the `PR Build` run of the pull
  request, and of its slowest `integration` job, with recent runs on other
  pull requests.
