"""A build id for the serving code, so the cache validator covers it (issue 171).

The read API's caching contract is "the snapshot id is the cache key" (issue 116). For
data responses that is *almost* right — a body is a function of the snapshot and the
query — but not quite: **the serve code is a second input.** Change an endpoint's SELECT
list, restart without republishing, and every client holding the old ETag is answered
``304`` with an empty body forever. Not even a hard reload escapes it: ``Ctrl+Shift+R``
still sends the conditional request and the validator still matches, so the only ways out
were clearing site data or publishing a new snapshot.

That is the same root cause as #162 — the snapshot id is a valid validator only when the
response content is genuinely a function of ``current`` — on the half that issue did not
cover. #162 fixed the static mount by validating those files on their content; here the
content genuinely does depend on the snapshot, so the fix is to widen the validator rather
than replace it: :mod:`.app` stamps ``"<snapshot_id>-<app_build_id()>"``, and a code deploy
rotates every validator exactly once while steady-state revalidation stays as cheap as it
was.

It matters because the pipeline decouples deploys from publishes on purpose: ``python -m
src.load`` / ``python -m src.publish`` are separate from shipping serve code, and a bugfix
to a serve query is expected to take effect on restart. Without this it did so for a cold
client and not for a warm one — the worst shape for a bug, because it looks fixed to
whoever tests in a fresh browser.

**Why a source hash rather than a git sha.** A commit sha is stable for a deployment but
blind to a working tree, and the local edit-and-restart loop is exactly where this bites;
hashing the bytes that are actually imported is right in both cases and needs nothing baked
in at build time. **Why all of** ``src/`` **rather than just** ``src/serve/``: a response
body is shaped by more than the endpoint module — the manifest reader, the config, the
shared query helpers — and there is no honest line to draw around "the serve code" that
those fall outside of, so narrowing the net would reintroduce the bug for exactly the
imports that are easiest to forget.

The wider net does mean an edit to, say, ``src/load`` rotates a validator it could not
have affected. That is bounded and cheap: the id is fixed for the life of the process, so
the cost is one extra ``200`` per client per **restart**, and shipping any code is already
what a restart means — a running server serving a stable snapshot revalidates exactly as
cheaply as it did before. Paying that to keep the validator honest is the better side of
the trade. The hash itself is a few milliseconds over ~370 KB of source, paid once per
process at startup.
"""

import hashlib
import os
from functools import cache

# The package whose bytes decide what a response looks like: `src/`, this module's parent.
_SOURCE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Truncated like the static assets' content ETag, and for the same reason: this is a cache
# validator, not a security claim, and a shorter header is cheaper on every conditional
# request. Shorter than `static.py`'s 32 because it carries far less: that hash has to keep
# every file on the site distinct from every version of itself, while this one only has to
# tell one deployment's source from the next, and it rides on every response next to a
# snapshot id that is already 25 characters.
_ID_LENGTH = 12


def source_fingerprint(root):
    """A short hex digest over every ``.py`` file under ``root``, path and bytes.

    Deterministic across processes, hosts, and checkouts: files are walked in sorted order
    and identified by their ``/``-joined path relative to ``root``, so the same source
    fingerprints the same on Windows and Linux, and a fresh clone (which rewrites every
    mtime) does not rotate it. Only ``.py`` is hashed — the dashboards' own bytes are
    validated on their content by :class:`~.static.ContentHashedStaticFiles`, and pulling
    the 35 MB of vendored wasm into a startup hash to no benefit would be its own bug.
    """
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            # Feed the path as well as the content so that moving or renaming a module —
            # which changes what runs without changing any file's bytes — still rotates
            # the id, and length-prefix it so no path/content pair can be reassembled into
            # a different one that hashes the same.
            digest.update(f"{len(rel)}:{rel}\0".encode())
            with open(path, "rb") as handle:
                digest.update(handle.read())
    return digest.hexdigest()[:_ID_LENGTH]


@cache
def app_build_id():
    """The fingerprint of the serving code this process is running.

    Computed once and memoised for the life of the process — deliberately, on two counts:
    a validator that shifted mid-process would answer ``200`` to clients that are perfectly
    up to date, and re-walking the tree per request would put a filesystem scan on the path
    of every response. Restarting the server is what picks up a code change, which is
    already what deploying one means.
    """
    return source_fingerprint(_SOURCE_ROOT)
