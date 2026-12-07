"""Test-build failpoints for deterministic crash injection (D17).

pk-000414 D17 + pk-000415 section 2.4: failpoints exist ONLY in a
test build. Two environment conditions must BOTH hold before any
hook in this package can fire:

* ``ARTIFACT_LOREKEEPER_TEST_BUILD=1`` -- the explicit test-build
  flag (the same flag ``refimpl.cli.test_build()`` reports), and
* ``LOREKEEPER_FAILPOINT=<family>.<boundary>`` naming exactly one
  boundary.

In a default (production) build every function here is inert:
``hit()`` returns immediately and the durable-write paths in
``refimpl.core`` execute byte-identically to a build with no hooks.
``doctor`` reports loudly in both directions: failpoint variables
present without the test-build flag are a finding (they are ignored),
and hooks armed under a test build are announced as ACTIVE.

Protocol (pk-000415 2.4, GPT's pattern): when the armed boundary is
reached, the child writes the boundary name, newline-terminated, to
the pipe whose descriptor the controller passed via
``LOREKEEPER_FAILPOINT_FD`` (an inheritable fd handed over with
``pass_fds``), then waits forever. The controller reads the name --
no sleeps, no timing guesses -- and sends SIGKILL. If the fd
variable is absent the announcement falls back to stderr; the wait
is the same.
"""

import os
import time

TEST_BUILD_ENV = "ARTIFACT_LOREKEEPER_TEST_BUILD"
FAILPOINT_ENV = "LOREKEEPER_FAILPOINT"
FAILPOINT_FD_ENV = "LOREKEEPER_FAILPOINT_FD"


def test_build():
    """True only under the explicit test-build flag."""
    return os.environ.get(TEST_BUILD_ENV) == "1"


def named():
    """The boundary named by the environment, or None."""
    return os.environ.get(FAILPOINT_ENV) or None


def present():
    """Failpoint variables are present in the environment at all,
    regardless of the test-build gate (doctor's foreign-env case)."""
    return sorted(k for k in os.environ
                  if k.startswith("LOREKEEPER_FAILPOINT"))


def armed(name):
    """True iff hooks are live AND this boundary is the named one."""
    return test_build() and named() == name


def hooks_active():
    """True iff some hook can actually fire in this process."""
    return test_build() and named() is not None


def hit(name):
    """Announce the armed boundary on the controller pipe and wait
    to be killed. A no-op unless ``armed(name)``."""
    if not armed(name):
        return
    try:
        fd = int(os.environ.get(FAILPOINT_FD_ENV, ""))
    except ValueError:
        fd = 2
    try:
        os.write(fd, (name + "\n").encode("utf-8"))
    except OSError:
        pass
    while True:
        time.sleep(3600)
