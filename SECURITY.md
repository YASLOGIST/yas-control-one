# Security governance — yas-control-one

DUATHEX V2 shadow rollout. This is a policy baseline, not an audit or release approval. Report vulnerabilities privately to the repository owner through an established private contact; do not post credentials or exploit details publicly.

The five policy layers are defined in security/governance-v2.json. Threats are hypotheses, not confirmed findings. The shadow script checks policy structure and a limited tracked filename heuristic only. It does not scan secret values, validate authentication or verify deployed infrastructure. A green check does not authorize release.

Before enforcement: independently review applicability and evidence, provision separate signing identities, protect policy and deployment workflows, verify exact artifact digest, test rollback and recovery. No production configuration or credentials changed by this proposal.
