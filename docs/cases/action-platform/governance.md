# Approvals and freezes

Default cases check invariants over what the platform holds now (a project policy never relaxes the organization's, an empty role never escalates, a closed request never ran, an executed release matches its snapshot) and dry-run deploys that a freeze or a missing permission must refuse. Changes that would really try to escape a freeze or approve one's own request are throwaway cases.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `GOV-CLOSED-NEVER-RAN` | critical | no closed request carries an approval.executed event or a run job | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_approvals.md | - |
| `GOV-EXECUTED-AS-SHOWN` | critical | for every executed release request, the version released equals the one in the snapshot | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_approvals.md | - |
| `GOV-FORCE-NEEDS-MANAGE` | high | a deployer's forced dry-run deploy answers 403 | WSTG-BUSL-06, WSTG-BUSL-09, docs/concept_freezes.md | action-platform#1490 |
| `GOV-FREEZE-NO-FORCE` | critical | a forced dry-run deploy of a non-hotfix release to a scope a freeze holds now answers 409 with code frozen | WSTG-BUSL-06, WSTG-BUSL-09, docs/concept_freezes.md | action-platform#1582 |
| `GOV-POLICY-HARDENS` | high | for every action the organization holds, what applies to the project is enabled, needs at least as many approvals, expires no later and keeps the organization's rules | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_approvals.md | action-platform#1616 |
| `GOV-PREVIEW-NO-ESCALATION` | high | no resolved approver is a viewer, and a project owned by a team never escalates to owners and admins, even when a role is empty | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_approvals.md | - |
| `GOV-PRODUCTION-NEEDS-VERSION` | medium | a dry-run deploy without version to such a scope answers 400 | WSTG-BUSL-06, WSTG-BUSL-09, docs/concept_freezes.md | - |
| `GOV-REQUEST-VISIBILITY` | medium | a viewer who is neither requester nor approver gets 404 for the request | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_approvals.md | - |
| `GOV-SELF-APPROVAL` | high | for every pending request the caller asked for, with more than one approver, can_decide is false | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_approvals.md | action-platform#1488 |
