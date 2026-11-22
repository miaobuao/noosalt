use super::*;

/// Synthetic verified evidence isolates resource queries from cryptography.
pub(crate) struct TestSealBasis {
    domain: AccessDomainId,
    resource: ResourceId,
    policy: DomainControlId,
    phase: u64,
    policies: PersistentSet<DomainControlId>,
    groups: PersistentMap<GroupId, DomainGroupState>,
    confirmations: Confirmations,
    history: SelectedHistory,
}

impl TestSealBasis {
    pub fn new(
        domain: AccessDomainId,
        resource: ResourceId,
        policy: DomainControlId,
        phase: u64,
        policies: BTreeSet<DomainControlId>,
        sealed: BTreeSet<FactId>,
    ) -> Self {
        let by_resource = if sealed.is_empty() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(resource, sealed.clone())])
        };
        Self {
            domain,
            resource,
            policy,
            phase,
            policies: policies.into_iter().collect(),
            groups: PersistentMap::new(),
            confirmations: Confirmations {
                inner: Arc::new(ConfirmationsInner {
                    facts: sealed
                        .into_iter()
                        .map(|fact| {
                            (
                                fact,
                                Confirmation {
                                    resource,
                                    controls: BTreeSet::from([policy]),
                                },
                            )
                        })
                        .collect(),
                    by_resource,
                }),
            },
            history: SelectedHistory::new(policy),
        }
    }

    pub fn basis(&self) -> SealBasis<'_> {
        DomainSealBasis {
            domain: self.domain,
            policy: self.policy,
            phase: self.phase,
            policies: &self.policies,
            groups: &self.groups,
            confirmations: &self.confirmations,
            history: &self.history,
        }
        .for_resource(self.resource)
    }

    pub fn path<'authority, 'proof>(
        &'authority self,
        proofs: &'proof [(DomainControlId, ResourceSealProof)],
    ) -> ResourceSealValidationPath<'authority, 'proof> {
        assert!(!proofs.is_empty());
        ResourceSealValidationPath {
            anchor: self.basis(),
            scopes: proofs
                .iter()
                .map(|_| self.basis().validation_scope())
                .collect(),
            proofs,
        }
    }
}
