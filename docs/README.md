# keyrotator documentation

Start here:

- [README](../README.md) for installation, `uvx`, and the current command
  surface.
- [CHANGELOG](../CHANGELOG.md) for semantic-version policy and release history.
- [Goals](goals.md) for product scope and invariants.
- [Operations](operations.md) for local workflows.
- [Chinese operator quickstart](operator-quickstart-cn.md) for opening the
  loopback page, adding keys, using standby values, rotating, and issuing
  described handoff codes.
- [Deployment](deployment.md) for local, pinned-release, and combined `uvx`
  invocation.
- [Inventory](inventory.md) for metadata and artifact ownership.
- [Decisions](decisions.md) for durable architecture choices.
- [Status](status.md) for the current baseline.
- [Roadmap](status/roadmap.md) for remaining work.
- [Known issues](status/known-issues.md) for risks and release blockers.
- [Contract v1](product/keyrotator-contract-v1.md) for the frozen generic
  contract.
- [Generic integration profile](product/keyrotator-contract-generic-integration-profile-v1.md)
  for the additive `generic-integration.v1` contract.
- [Contract v1 legacy clarification](product/keyrotator-contract-v1-clarification.md)
  for the pending wording decision.
- [OpenRouter provider rotation](providers/openrouter.md) for the first real
  Provider adapter and its credential boundary.

Makucut manifests, target registries, sink adapters, deployment orchestration,
and Local Worker behavior belong to the independent `makucut-keys` project.
This documentation set contains only the generic keyrotator product boundary
and the installed-command integration contract.
