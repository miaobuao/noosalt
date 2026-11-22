use crate::RuleError;
use crate::authority::Role;
use crate::grants::{GrantAction, GrantAudience};
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, DomainControlId, ObjectId, UserId};

fn any_role() -> Role {
    match kani::any::<u8>() % 4 {
        0 => Role::Owner,
        1 => Role::Manager {
            editors: kani::any(),
            viewers: kani::any(),
        },
        2 => Role::Editor,
        _ => Role::Viewer,
    }
}

#[kani::proof]
fn role_intersect_lattice_laws() {
    let a = any_role();
    let b = any_role();
    let c = any_role();

    // Commutativity & Idempotence
    assert_eq!(a.intersect(b), b.intersect(a));
    assert_eq!(a.intersect(a), a);

    // Associativity
    assert_eq!(a.intersect(b).intersect(c), a.intersect(b.intersect(c)));

    // Identity & Zero (Lattice bounds)
    assert_eq!(a.intersect(Role::Owner), a);
    assert_eq!(a.intersect(Role::Viewer), Role::Viewer);

    // Privilege & delegation monotonicity homomorphisms
    assert_eq!(a.intersect(b).can_edit(), a.can_edit() && b.can_edit());
    assert_eq!(
        a.intersect(b).can_manage(c),
        a.can_manage(c) && b.can_manage(c)
    );
}

#[kani::proof]
fn role_can_manage_hierarchy() {
    let a = any_role();
    let b = any_role();

    assert!(!Role::Viewer.can_manage(b));
    assert!(!Role::Editor.can_manage(b));
    assert!(Role::Owner.can_manage(b));

    if a != Role::Owner {
        assert!(!a.can_manage(Role::Owner));
        assert!(!a.can_manage(Role::Manager {
            editors: kani::any(),
            viewers: kani::any(),
        }));
    }
}

#[kani::proof]
fn grant_action_validation_invariants() {
    let is_targeted: bool = kani::any();
    let has_max: bool = kani::any();
    let max_val: u32 = kani::any();
    let user = UserId::from_bytes([kani::any(); 32]);
    let domain = AccessDomainId::from_bytes([kani::any(); 32]);
    let domain_genesis = DomainControlId::from_object_id(ObjectId::from_bytes([kani::any(); 32]));
    let include_history: bool = kani::any();
    let role = any_role();

    let audience = if is_targeted {
        GrantAudience::Targeted(user)
    } else {
        GrantAudience::Open {
            max_uses: if has_max { Some(max_val) } else { None },
        }
    };

    let action = GrantAction::AdmitMember {
        domain,
        domain_genesis,
        space: None,
        role,
        include_history,
        audience: audience.clone(),
    };
    let result = action.validate_structure();
    if role == Role::Owner || matches!(audience, GrantAudience::Open { max_uses: Some(0) }) {
        assert_eq!(result, Err(RuleError::InvalidChange));
    } else {
        assert_eq!(result, Ok(()));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn role_decode_arbitrary_bytes_no_panic() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok(role) = Role::from_canonical_bytes(&buf[..len]) {
        assert_eq!(role.can_edit(), role != Role::Viewer);
        assert_eq!(
            role.is_manager_or_owner(),
            matches!(role, Role::Owner | Role::Manager { .. })
        );
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn grant_audience_decode_invariants() {
    let buf: [u8; 12] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok(GrantAudience::Open { max_uses }) = GrantAudience::from_canonical_bytes(&buf[..len]) {
        assert!(max_uses != Some(0));
    }
}
