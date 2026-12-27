# Upgrade policy
Admit a new repository only after all three gates.

1. Link to a measured bottleneck encountered this week. Record a baseline and a specific improvement target.
2. Verify maintainers, recent releases, license, dependency health and issue response. Pin the reviewed revision.
3. Run snyk/agent-scan and exercise the pinned candidate in a zero-credential Docker sandbox without host state. Review findings, rerun regressions and document rollback.

Missing tools or evidence block adoption. Obtain explicit installation and service approval separately. No downloads or scans are implied by this document.
