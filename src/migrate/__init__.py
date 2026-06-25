"""Migration & validation harness (issue 008).

Proves the migrated tier (silver -> scratch gold) reproduces the live warehouse, then
promotes it under the strangler pattern. The pieces:

* :mod:`src.migrate.checkpoint` — read the pipeline checkpoint (the validation oracle).
* :mod:`src.migrate.validate`   — build scratch gold, gate on count + md5 key parity.
* :mod:`src.migrate.cutover`    — promote the validated tier and archive the JSON stores.
* :mod:`src.migrate.lineage`    — demonstrate live lineage (silver<-bronze, gold<-silver).
"""
