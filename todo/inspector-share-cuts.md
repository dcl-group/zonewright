# Inspector: share zone cuts between discoveries from the root

Requested by an application on 2026-12-07, after the review of 0.4.0. Not in 0.4.0.

Every discovery from the root walks down from the root again; only the final list of name servers is
cached. A cold check of about twenty names costs roughly a hundred questions. Delegations found on
the way (the cuts) could be kept and reused, each for no longer than its TTL and never longer than
`ns_cache_ttl`.

To decide first: the bounds of that memory, and that a reused cut never outlives a changed
delegation by more than the list cache already allows.
