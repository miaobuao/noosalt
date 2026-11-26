//! Authoritative runtime stable logical instance (`InstanceId` / `SurfaceId`) four-state machine,
//! single-flight `ResumeOperation` coordination, monotonic `wmSeq` event ordering, and
//! `SessionSnapshot` handoff for the global Session Workbench.

use std::collections::{BTreeMap, BTreeSet};

use peer_fabric::{AccessDomainId, ObjectId};
use serde::{Deserialize, Serialize};

use super::manifest::{DomainKind, LaunchType, PackageRef};

/// Stable logical instance identifier surviving LRU suspension and resume until explicit close.
pub type InstanceId = String;

/// Stable primary view identifier (1:1 bound to an instance's `"main"` view).
pub type SurfaceId = String;

/// Monotonic single-flight resume operation identifier.
pub type ResumeOpId = u64;

/// Monotonic suspension checkpoint request identifier.
pub type SuspendReqId = u64;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum InstanceState {
    Running {
        pid: String,
    },
    Suspending {
        pid: String,
        #[serde(rename = "suspendReqId")]
        suspend_req_id: SuspendReqId,
    },
    Dormant,
    Resuming {
        #[serde(rename = "opId")]
        op_id: ResumeOpId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceCloseReason {
    UserClosed,
    AppExited,
    Crashed,
    TargetDeleted,
    PermissionRevoked,
    PackageRemoved,
    ReapprovalRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchOrigin {
    Sidebar,
    DerivedIntent,
    Launcher,
    Companion,
    SystemRestore,
}

/// Immutable target metadata preserved across suspension for `launchType: "specified"` instances
/// so resuming rebinds the exact `/open/<handleId>` path and downgrades `writable` if needed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpecifiedTargetMeta {
    pub target_key: String,
    pub resource_domain_hex: String,
    pub resource_object_hex: String,
    pub handle_id: String,
    pub requested_action: String,
    pub writable: bool,
}

impl SpecifiedTargetMeta {
    pub fn target_key_for(domain: AccessDomainId, object: ObjectId) -> String {
        format!(
            "{}:{}",
            hex::encode(domain.as_bytes()),
            hex::encode(object.as_bytes())
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceMeta {
    pub instance_id: InstanceId,
    pub surface_id: SurfaceId,
    pub state: InstanceState,
    pub context_domain_hex: String,
    pub domain_kind: DomainKind,
    pub package_ref: String,
    pub app_id: String,
    pub unit_id: String,
    pub title: String,
    pub icon_data_url: Option<String>,
    pub launch_type: LaunchType,
    pub suspendable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum WmEvent {
    InstanceReady {
        seq: u64,
        instance: InstanceMeta,
        #[serde(rename = "sourceSurface", skip_serializing_if = "Option::is_none")]
        source_surface: Option<SurfaceId>,
        #[serde(rename = "launchOrigin")]
        launch_origin: LaunchOrigin,
        #[serde(rename = "focusGrant", skip_serializing_if = "Option::is_none")]
        focus_grant: Option<String>,
    },
    InstanceStateChanged {
        seq: u64,
        #[serde(rename = "instanceId")]
        instance_id: InstanceId,
        #[serde(rename = "surfaceId")]
        surface_id: SurfaceId,
        state: InstanceState,
        #[serde(rename = "focusGrant", skip_serializing_if = "Option::is_none")]
        focus_grant: Option<String>,
    },
    InstanceClosed {
        seq: u64,
        #[serde(rename = "instanceId")]
        instance_id: InstanceId,
        #[serde(rename = "surfaceId")]
        surface_id: SurfaceId,
        reason: InstanceCloseReason,
    },
    SurfaceTitleChanged {
        seq: u64,
        #[serde(rename = "instanceId")]
        instance_id: InstanceId,
        #[serde(rename = "surfaceId")]
        surface_id: SurfaceId,
        title: String,
    },
}

impl WmEvent {
    pub const fn seq(&self) -> u64 {
        match self {
            Self::InstanceReady { seq, .. }
            | Self::InstanceStateChanged { seq, .. }
            | Self::InstanceClosed { seq, .. }
            | Self::SurfaceTitleChanged { seq, .. } => *seq,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    pub wm_seq: u64,
    pub instances: Vec<InstanceMeta>,
}

/// Active single-flight resume operation state tracked by the runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResumeOperation {
    pub op_id: ResumeOpId,
    pub instance_id: InstanceId,
    pub focus_eligible: bool,
    pub seat_epoch: Option<u64>,
    /// True when promoted by an explicit `OpenOperation` / `LaunchOperation` hit on this instance:
    /// completion emits a single `InstanceReady` (never racing `InstanceStateChanged`) and is
    /// immune to earlier `visible = false` aborts.
    pub promoted_to_ready: bool,
    pub promoted_source_surface: Option<SurfaceId>,
    pub promoted_origin: Option<LaunchOrigin>,
    pub promoted_focus_grant: Option<String>,
    /// Tombstoned when `Close` or permission revocation lands mid-resume so any arriving PID is killed.
    pub tombstoned_reason: Option<InstanceCloseReason>,
}

#[derive(Clone, Debug)]
struct InstanceEntry {
    meta: InstanceMeta,
    active_pid: Option<u64>,
    specified_target: Option<SpecifiedTargetMeta>,
}

/// Action returned when matching an existing logical instance on `Open`/`Launch`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MatchExistingOutcome {
    /// Already `Running { pid }` — reused directly (single `InstanceReady` emitted).
    ReusedRunning {
        instance_id: InstanceId,
        surface_id: SurfaceId,
        pid: u64,
        event: WmEvent,
    },
    /// Was `Suspending { pid, suspend_req_id }` — cancelled suspension, reverted to `Running { pid }`.
    CancelledSuspend {
        instance_id: InstanceId,
        surface_id: SurfaceId,
        pid: u64,
        cancelled_suspend_req_id: SuspendReqId,
        event: WmEvent,
    },
    /// Was `Dormant` — transitioned into single-flight promoted `Resuming { op_id }` (caller must spawn new pid).
    StartedPromotedResume {
        instance_id: InstanceId,
        surface_id: SurfaceId,
        op_id: ResumeOpId,
        specified_target: Option<SpecifiedTargetMeta>,
    },
    /// Already `Resuming { op_id }` — coalesced & promoted onto existing single-flight `op_id`.
    CoalescedIntoResume {
        instance_id: InstanceId,
        surface_id: SurfaceId,
        op_id: ResumeOpId,
    },
}

/// Result of calling `request_visible_resume` when a `Dormant` or `Resuming` surface becomes visible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VisibleResumeOutcome {
    /// Not dormant/resuming (already running or unknown).
    NoOp,
    /// Transitioned `Dormant -> Resuming { op_id }` (caller should spawn new pid asynchronously).
    Started {
        op_id: ResumeOpId,
        instance_id: InstanceId,
        surface_id: SurfaceId,
        specified_target: Option<SpecifiedTargetMeta>,
        event: Box<WmEvent>,
    },
    /// Already `Resuming { op_id }` — coalesced cleanly; `focus_eligible` upgraded if authorized.
    Coalesced {
        op_id: ResumeOpId,
        focus_eligible: bool,
    },
}

/// Result of completing an async `ResumeOperation` with a newly spawned `pid`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompleteResumeOutcome {
    /// Completed normally into `Running { pid }`, emitting either a single `InstanceReady` (if promoted)
    /// or `InstanceStateChanged(Running)` (with optional `focus_grant` iff `focus_eligible` and epoch valid).
    Running {
        event: WmEvent,
        should_issue_focus_grant: bool,
        seat_epoch: Option<u64>,
    },
    /// Operation was tombstoned mid-flight (e.g. `Close` / revoke) or stale — caller MUST kill `new_pid` immediately!
    KillAbortedPid {
        new_pid: u64,
        event: Option<WmEvent>,
    },
}

/// Result of `on_surface_hidden` while an instance is in `Resuming`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HideDuringResumeOutcome {
    /// Not resuming or promoted by Open/Launch (immune to hide abort).
    NoAbort,
    /// Unpromoted resume aborted before new pid arrived -> reverted cleanly to `Dormant`.
    AbortedToDormant {
        op_id: ResumeOpId,
        event: Box<WmEvent>,
    },
}

/// Authoritative per-session runtime instance state machine.
#[derive(Debug, Default)]
pub struct InstanceRegistry {
    wm_seq: u64,
    next_instance_num: u64,
    next_suspend_req: SuspendReqId,
    next_resume_op: ResumeOpId,
    instances: BTreeMap<InstanceId, InstanceEntry>,
    surface_to_instance: BTreeMap<SurfaceId, InstanceId>,
    pid_to_instance: BTreeMap<u64, InstanceId>,
    /// Dead PIDs are permanently retired so stale PIDs can never resurrect an instance.
    retired_pids: BTreeSet<u64>,
    /// Active single-flight resume operations keyed by `op_id`.
    active_resumes: BTreeMap<ResumeOpId, ResumeOperation>,
    /// Tombstoned resume operations awaiting straggler completion so arriving PIDs are killed.
    tombstoned_resumes: BTreeMap<ResumeOpId, InstanceCloseReason>,
}

impl InstanceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn wm_seq(&self) -> u64 {
        self.wm_seq
    }

    fn next_seq(&mut self) -> u64 {
        self.wm_seq = self.wm_seq.saturating_add(1);
        self.wm_seq
    }

    pub fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            wm_seq: self.wm_seq,
            instances: self.instances.values().map(|e| e.meta.clone()).collect(),
        }
    }

    pub fn get_by_instance(&self, instance_id: &str) -> Option<&InstanceMeta> {
        self.instances.get(instance_id).map(|e| &e.meta)
    }

    pub fn get_by_surface(&self, surface_id: &str) -> Option<&InstanceMeta> {
        let id = self.surface_to_instance.get(surface_id)?;
        self.get_by_instance(id)
    }

    pub fn instance_id_for_pid(&self, pid: u64) -> Option<&str> {
        self.pid_to_instance.get(&pid).map(String::as_str)
    }

    pub fn surface_id_for_pid(&self, pid: u64) -> Option<&str> {
        let id = self.pid_to_instance.get(&pid)?;
        self.instances.get(id).map(|e| e.meta.surface_id.as_str())
    }

    pub fn active_pid_for_surface(&self, surface_id: &str) -> Option<u64> {
        let id = self.surface_to_instance.get(surface_id)?;
        self.instances.get(id).and_then(|e| e.active_pid)
    }

    pub fn is_pid_retired(&self, pid: u64) -> bool {
        self.retired_pids.contains(&pid)
    }

    /// Finds an existing logical instance matching `singleton` or `specified` deduplication rules.
    pub fn find_dedup_instance(
        &self,
        context_domain_hex: &str,
        package_ref: &PackageRef,
        unit_id: &str,
        launch_type: LaunchType,
        specified_target_key: Option<&str>,
    ) -> Option<InstanceId> {
        let pkg_key = package_ref.domain_local_key();
        match launch_type {
            LaunchType::Multiton => None,
            LaunchType::Singleton => self
                .instances
                .values()
                .find(|e| {
                    e.meta.context_domain_hex == context_domain_hex
                        && e.meta.package_ref == pkg_key
                        && e.meta.unit_id == unit_id
                })
                .map(|e| e.meta.instance_id.clone()),
            LaunchType::Specified => {
                let key = specified_target_key?;
                self.instances
                    .values()
                    .find(|e| {
                        e.meta.context_domain_hex == context_domain_hex
                            && e.meta.package_ref == pkg_key
                            && e.meta.unit_id == unit_id
                            && e.specified_target
                                .as_ref()
                                .is_some_and(|t| t.target_key == key)
                    })
                    .map(|e| e.meta.instance_id.clone())
            }
        }
    }

    /// Registers a brand-new running logical instance and emits `WmEvent::InstanceReady`.
    #[allow(
        clippy::too_many_arguments,
        reason = "instance registration captures complete three-axis identity and launch metadata"
    )]
    pub fn register_new_running(
        &mut self,
        pid: u64,
        context_domain_hex: String,
        domain_kind: DomainKind,
        package_ref: &PackageRef,
        app_id: String,
        unit_id: String,
        title: String,
        icon_data_url: Option<String>,
        launch_type: LaunchType,
        specified_target: Option<SpecifiedTargetMeta>,
        source_surface: Option<SurfaceId>,
        launch_origin: LaunchOrigin,
        focus_grant: Option<String>,
    ) -> WmEvent {
        self.next_instance_num = self.next_instance_num.saturating_add(1);
        let instance_id = format!("inst-{}", self.next_instance_num);
        let surface_id = format!("surf-{}", self.next_instance_num);
        let meta = InstanceMeta {
            instance_id: instance_id.clone(),
            surface_id: surface_id.clone(),
            state: InstanceState::Running {
                pid: pid.to_string(),
            },
            context_domain_hex,
            domain_kind,
            package_ref: package_ref.domain_local_key(),
            app_id,
            unit_id,
            title,
            icon_data_url,
            launch_type,
            suspendable: false,
        };
        self.instances.insert(
            instance_id.clone(),
            InstanceEntry {
                meta: meta.clone(),
                active_pid: Some(pid),
                specified_target,
            },
        );
        self.surface_to_instance
            .insert(surface_id, instance_id.clone());
        self.pid_to_instance.insert(pid, instance_id);
        let seq = self.next_seq();
        WmEvent::InstanceReady {
            seq,
            instance: meta,
            source_surface,
            launch_origin,
            focus_grant,
        }
    }

    /// Handles an `OpenOperation` / `LaunchOperation` hitting an existing logical instance
    /// (`Running`, `Suspending`, `Dormant`, or `Resuming`).
    pub fn activate_existing_on_open_or_launch(
        &mut self,
        instance_id: &str,
        source_surface: Option<SurfaceId>,
        launch_origin: LaunchOrigin,
        focus_grant: Option<String>,
        seat_epoch: Option<u64>,
    ) -> Option<MatchExistingOutcome> {
        let state = self.instances.get(instance_id)?.meta.state.clone();
        match state {
            InstanceState::Running { .. } => {
                let entry = self.instances.get(instance_id)?;
                let pid = entry.active_pid?;
                let meta = entry.meta.clone();
                let seq = self.next_seq();
                let event = WmEvent::InstanceReady {
                    seq,
                    instance: meta.clone(),
                    source_surface,
                    launch_origin,
                    focus_grant,
                };
                Some(MatchExistingOutcome::ReusedRunning {
                    instance_id: meta.instance_id,
                    surface_id: meta.surface_id,
                    pid,
                    event,
                })
            }
            InstanceState::Suspending { suspend_req_id, .. } => {
                let (pid, meta) = {
                    let entry = self.instances.get_mut(instance_id)?;
                    let pid = entry.active_pid?;
                    entry.meta.state = InstanceState::Running {
                        pid: pid.to_string(),
                    };
                    (pid, entry.meta.clone())
                };
                let seq = self.next_seq();
                let event = WmEvent::InstanceReady {
                    seq,
                    instance: meta.clone(),
                    source_surface,
                    launch_origin,
                    focus_grant,
                };
                Some(MatchExistingOutcome::CancelledSuspend {
                    instance_id: meta.instance_id,
                    surface_id: meta.surface_id,
                    pid,
                    cancelled_suspend_req_id: suspend_req_id,
                    event,
                })
            }
            InstanceState::Dormant => {
                self.next_resume_op = self.next_resume_op.saturating_add(1);
                let op_id = self.next_resume_op;
                let (surface_id, specified_target) = {
                    let entry = self.instances.get_mut(instance_id)?;
                    entry.meta.state = InstanceState::Resuming { op_id };
                    (
                        entry.meta.surface_id.clone(),
                        entry.specified_target.clone(),
                    )
                };
                self.active_resumes.insert(
                    op_id,
                    ResumeOperation {
                        op_id,
                        instance_id: instance_id.to_owned(),
                        focus_eligible: true,
                        seat_epoch,
                        promoted_to_ready: true,
                        promoted_source_surface: source_surface,
                        promoted_origin: Some(launch_origin),
                        promoted_focus_grant: focus_grant,
                        tombstoned_reason: None,
                    },
                );
                Some(MatchExistingOutcome::StartedPromotedResume {
                    instance_id: instance_id.to_owned(),
                    surface_id,
                    op_id,
                    specified_target,
                })
            }
            InstanceState::Resuming { op_id } => {
                let surface_id = self.instances.get(instance_id)?.meta.surface_id.clone();
                if let Some(op) = self.active_resumes.get_mut(&op_id) {
                    op.promoted_to_ready = true;
                    op.focus_eligible = true;
                    op.seat_epoch = seat_epoch;
                    op.promoted_source_surface = source_surface;
                    op.promoted_origin = Some(launch_origin);
                    op.promoted_focus_grant = focus_grant;
                }
                Some(MatchExistingOutcome::CoalescedIntoResume {
                    instance_id: instance_id.to_owned(),
                    surface_id,
                    op_id,
                })
            }
        }
    }

    pub fn set_suspendable(&mut self, pid: u64, suspendable: bool) -> bool {
        let Some(id) = self.pid_to_instance.get(&pid).cloned() else {
            return false;
        };
        let Some(entry) = self.instances.get_mut(&id) else {
            return false;
        };
        if entry.active_pid != Some(pid) {
            return false;
        }
        entry.meta.suspendable = suspendable;
        true
    }

    pub fn set_title(&mut self, pid: u64, title: String) -> Option<WmEvent> {
        let id = self.pid_to_instance.get(&pid).cloned()?;
        let surface_id = {
            let entry = self.instances.get_mut(&id)?;
            if entry.active_pid != Some(pid) {
                return None;
            }
            if entry.meta.title == title {
                return None;
            }
            entry.meta.title = title.clone();
            entry.meta.surface_id.clone()
        };
        let seq = self.next_seq();
        Some(WmEvent::SurfaceTitleChanged {
            seq,
            instance_id: id,
            surface_id,
            title,
        })
    }

    /// Initiates real-time checkpoint suspension for a hidden `suspendable == true` running instance.
    pub fn begin_suspend(&mut self, instance_id: &str) -> Option<(u64, SuspendReqId, WmEvent)> {
        let (pid, req_id, surface_id) = {
            let entry = self.instances.get_mut(instance_id)?;
            if !entry.meta.suspendable {
                return None;
            }
            let InstanceState::Running { .. } = entry.meta.state else {
                return None;
            };
            let pid = entry.active_pid?;
            self.next_suspend_req = self.next_suspend_req.saturating_add(1);
            let req_id = self.next_suspend_req;
            entry.meta.state = InstanceState::Suspending {
                pid: pid.to_string(),
                suspend_req_id: req_id,
            };
            (pid, req_id, entry.meta.surface_id.clone())
        };
        let seq = self.next_seq();
        let event = WmEvent::InstanceStateChanged {
            seq,
            instance_id: instance_id.to_owned(),
            surface_id,
            state: InstanceState::Suspending {
                pid: pid.to_string(),
                suspend_req_id: req_id,
            },
            focus_grant: None,
        };
        Some((pid, req_id, event))
    }

    /// Confirms or rejects a `beforeSuspend` handshake. Stale `suspend_req_id` acks (e.g. V1 after V2)
    /// are strictly ignored so an outdated checkpoint can never suspend fresh state.
    pub fn acknowledge_suspend(
        &mut self,
        instance_id: &str,
        suspend_req_id: SuspendReqId,
        confirmed_suspendable: bool,
    ) -> Option<(Option<u64>, WmEvent)> {
        let (retired_pid, surface_id, next_state) = {
            let entry = self.instances.get_mut(instance_id)?;
            let InstanceState::Suspending {
                suspend_req_id: active_req,
                ..
            } = entry.meta.state
            else {
                return None;
            };
            if active_req != suspend_req_id {
                return None;
            }
            let pid = entry.active_pid?;
            if confirmed_suspendable {
                entry.active_pid = None;
                entry.meta.state = InstanceState::Dormant;
                (
                    Some(pid),
                    entry.meta.surface_id.clone(),
                    InstanceState::Dormant,
                )
            } else {
                let running = InstanceState::Running {
                    pid: pid.to_string(),
                };
                entry.meta.state = running.clone();
                entry.meta.suspendable = false;
                (None, entry.meta.surface_id.clone(), running)
            }
        };
        if let Some(pid) = retired_pid {
            self.pid_to_instance.remove(&pid);
            self.retired_pids.insert(pid);
        }
        let seq = self.next_seq();
        Some((
            retired_pid,
            WmEvent::InstanceStateChanged {
                seq,
                instance_id: instance_id.to_owned(),
                surface_id,
                state: next_state,
                focus_grant: None,
            },
        ))
    }

    /// Cancels an in-flight suspension (e.g. user switched back to the surface) and reverts to `Running`.
    pub fn cancel_suspend(&mut self, instance_id: &str) -> Option<(u64, SuspendReqId, WmEvent)> {
        let (pid, req_id, surface_id) = {
            let entry = self.instances.get_mut(instance_id)?;
            let InstanceState::Suspending { suspend_req_id, .. } = entry.meta.state else {
                return None;
            };
            let pid = entry.active_pid?;
            entry.meta.state = InstanceState::Running {
                pid: pid.to_string(),
            };
            (pid, suspend_req_id, entry.meta.surface_id.clone())
        };
        let seq = self.next_seq();
        let event = WmEvent::InstanceStateChanged {
            seq,
            instance_id: instance_id.to_owned(),
            surface_id,
            state: InstanceState::Running {
                pid: pid.to_string(),
            },
            focus_grant: None,
        };
        Some((pid, req_id, event))
    }

    /// Triggered when a `Dormant` or `Resuming` surface flips to `visible: true` in a committed frame.
    /// Enforces single-flight `ResumeOperation` and strict `focus_eligible` scoping.
    pub fn request_visible_resume(
        &mut self,
        surface_id: &str,
        focus_eligible: bool,
        seat_epoch: Option<u64>,
    ) -> VisibleResumeOutcome {
        let Some(instance_id) = self.surface_to_instance.get(surface_id).cloned() else {
            return VisibleResumeOutcome::NoOp;
        };
        let state = match self.instances.get(&instance_id) {
            Some(e) => e.meta.state.clone(),
            None => return VisibleResumeOutcome::NoOp,
        };
        match state {
            InstanceState::Dormant => {
                self.next_resume_op = self.next_resume_op.saturating_add(1);
                let op_id = self.next_resume_op;
                let specified_target = {
                    let Some(entry) = self.instances.get_mut(&instance_id) else {
                        return VisibleResumeOutcome::NoOp;
                    };
                    entry.meta.state = InstanceState::Resuming { op_id };
                    entry.specified_target.clone()
                };
                self.active_resumes.insert(
                    op_id,
                    ResumeOperation {
                        op_id,
                        instance_id: instance_id.clone(),
                        focus_eligible,
                        seat_epoch: if focus_eligible { seat_epoch } else { None },
                        promoted_to_ready: false,
                        promoted_source_surface: None,
                        promoted_origin: None,
                        promoted_focus_grant: None,
                        tombstoned_reason: None,
                    },
                );
                let seq = self.next_seq();
                let event = WmEvent::InstanceStateChanged {
                    seq,
                    instance_id: instance_id.clone(),
                    surface_id: surface_id.to_owned(),
                    state: InstanceState::Resuming { op_id },
                    focus_grant: None,
                };
                VisibleResumeOutcome::Started {
                    op_id,
                    instance_id,
                    surface_id: surface_id.to_owned(),
                    specified_target,
                    event: Box::new(event),
                }
            }
            InstanceState::Resuming { op_id } => {
                let effective_eligible = if let Some(op) = self.active_resumes.get_mut(&op_id) {
                    if focus_eligible {
                        op.focus_eligible = true;
                        op.seat_epoch = seat_epoch;
                    }
                    op.focus_eligible
                } else {
                    false
                };
                VisibleResumeOutcome::Coalesced {
                    op_id,
                    focus_eligible: effective_eligible,
                }
            }
            InstanceState::Running { .. } | InstanceState::Suspending { .. } => {
                VisibleResumeOutcome::NoOp
            }
        }
    }

    /// Triggered when a surface flips to `visible: false` while a `ResumeOperation` is in flight.
    pub fn on_surface_hidden(&mut self, surface_id: &str) -> HideDuringResumeOutcome {
        let Some(instance_id) = self.surface_to_instance.get(surface_id).cloned() else {
            return HideDuringResumeOutcome::NoAbort;
        };
        let InstanceState::Resuming { op_id } = self
            .instances
            .get(&instance_id)
            .map(|e| e.meta.state.clone())
            .unwrap_or(InstanceState::Dormant)
        else {
            return HideDuringResumeOutcome::NoAbort;
        };
        let Some(op) = self.active_resumes.get_mut(&op_id) else {
            return HideDuringResumeOutcome::NoAbort;
        };
        if op.promoted_to_ready {
            // Promoted Open/Launch resumes are immune to prior hide cancellation.
            return HideDuringResumeOutcome::NoAbort;
        }
        op.focus_eligible = false;
        op.seat_epoch = None;
        // Abort unpromoted resume before new pid has spawned -> cleanly revert to Dormant.
        self.active_resumes.remove(&op_id);
        if let Some(entry) = self.instances.get_mut(&instance_id) {
            entry.meta.state = InstanceState::Dormant;
        }
        let seq = self.next_seq();
        HideDuringResumeOutcome::AbortedToDormant {
            op_id,
            event: Box::new(WmEvent::InstanceStateChanged {
                seq,
                instance_id,
                surface_id: surface_id.to_owned(),
                state: InstanceState::Dormant,
                focus_grant: None,
            }),
        }
    }

    /// Completes a `ResumeOperation` with a newly allocated `new_pid` (old PIDs are never reused).
    pub fn complete_resume(
        &mut self,
        op_id: ResumeOpId,
        new_pid: u64,
        focus_grant: Option<String>,
    ) -> CompleteResumeOutcome {
        if self.tombstoned_resumes.remove(&op_id).is_some() {
            self.retired_pids.insert(new_pid);
            return CompleteResumeOutcome::KillAbortedPid {
                new_pid,
                event: None,
            };
        }
        if self.retired_pids.contains(&new_pid) {
            return CompleteResumeOutcome::KillAbortedPid {
                new_pid,
                event: None,
            };
        }
        let Some(op) = self.active_resumes.remove(&op_id) else {
            self.retired_pids.insert(new_pid);
            return CompleteResumeOutcome::KillAbortedPid {
                new_pid,
                event: None,
            };
        };
        let Some(entry) = self.instances.get_mut(&op.instance_id) else {
            self.retired_pids.insert(new_pid);
            return CompleteResumeOutcome::KillAbortedPid {
                new_pid,
                event: None,
            };
        };
        if entry.meta.state != (InstanceState::Resuming { op_id }) {
            self.retired_pids.insert(new_pid);
            return CompleteResumeOutcome::KillAbortedPid {
                new_pid,
                event: None,
            };
        }

        entry.active_pid = Some(new_pid);
        entry.meta.state = InstanceState::Running {
            pid: new_pid.to_string(),
        };
        let meta = entry.meta.clone();
        self.pid_to_instance
            .insert(new_pid, meta.instance_id.clone());

        let seq = self.next_seq();
        if op.promoted_to_ready {
            let grant = focus_grant.or(op.promoted_focus_grant);
            CompleteResumeOutcome::Running {
                event: WmEvent::InstanceReady {
                    seq,
                    instance: meta,
                    source_surface: op.promoted_source_surface,
                    launch_origin: op.promoted_origin.unwrap_or(LaunchOrigin::Launcher),
                    focus_grant: grant,
                },
                should_issue_focus_grant: true,
                seat_epoch: op.seat_epoch,
            }
        } else {
            let grant = if op.focus_eligible { focus_grant } else { None };
            CompleteResumeOutcome::Running {
                event: WmEvent::InstanceStateChanged {
                    seq,
                    instance_id: meta.instance_id,
                    surface_id: meta.surface_id,
                    state: InstanceState::Running {
                        pid: new_pid.to_string(),
                    },
                    focus_grant: grant,
                },
                should_issue_focus_grant: op.focus_eligible,
                seat_epoch: op.seat_epoch,
            }
        }
    }

    /// Fails a `ResumeOperation` (e.g. target deleted, permission revoked, package removed, or
    /// reapproval required) by atomically closing the logical instance and emitting `InstanceClosed`.
    pub fn fail_resume(
        &mut self,
        op_id: ResumeOpId,
        reason: InstanceCloseReason,
    ) -> Option<WmEvent> {
        let op = self.active_resumes.remove(&op_id)?;
        self.close_instance(&op.instance_id, reason)
            .map(|(_, ev)| ev)
    }

    /// Atomically closes a logical instance in ANY state (`Running`, `Suspending`, `Dormant`, `Resuming`).
    /// Returns any active `pid` that must be killed by the caller along with `WmEvent::InstanceClosed`.
    pub fn close_instance(
        &mut self,
        instance_id: &str,
        reason: InstanceCloseReason,
    ) -> Option<(Option<u64>, WmEvent)> {
        let entry = self.instances.remove(instance_id)?;
        self.surface_to_instance.remove(&entry.meta.surface_id);
        if let Some(pid) = entry.active_pid {
            self.pid_to_instance.remove(&pid);
            self.retired_pids.insert(pid);
        }
        if let InstanceState::Resuming { op_id } = entry.meta.state {
            self.active_resumes.remove(&op_id);
            self.tombstoned_resumes.insert(op_id, reason);
        }
        let seq = self.next_seq();
        Some((
            entry.active_pid,
            WmEvent::InstanceClosed {
                seq,
                instance_id: entry.meta.instance_id,
                surface_id: entry.meta.surface_id,
                reason,
            },
        ))
    }

    /// Closes an instance identified by its live `pid` (e.g. container crash or process exit).
    pub fn close_by_pid(
        &mut self,
        pid: u64,
        reason: InstanceCloseReason,
    ) -> Option<(InstanceId, SurfaceId, WmEvent)> {
        let instance_id = self.pid_to_instance.get(&pid).cloned()?;
        let (_, ev) = self.close_instance(&instance_id, reason)?;
        let surface_id = match &ev {
            WmEvent::InstanceClosed { surface_id, .. } => surface_id.clone(),
            _ => String::new(),
        };
        Some((instance_id, surface_id, ev))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg() -> PackageRef {
        PackageRef::built_in("com.noosalt.markdown")
    }

    fn spawn_one(reg: &mut InstanceRegistry, pid: u64, launch_type: LaunchType) -> InstanceMeta {
        let ev = reg.register_new_running(
            pid,
            "aa".repeat(32),
            DomainKind::Space,
            &pkg(),
            "com.noosalt.markdown".to_owned(),
            "main".to_owned(),
            "Notes".to_owned(),
            None,
            launch_type,
            (launch_type == LaunchType::Specified).then(|| SpecifiedTargetMeta {
                target_key: "dom:obj".to_owned(),
                resource_domain_hex: "aa".repeat(32),
                resource_object_hex: "bb".repeat(32),
                handle_id: "h1".to_owned(),
                requested_action: "edit".to_owned(),
                writable: true,
            }),
            None,
            LaunchOrigin::DerivedIntent,
            Some("fg-1".to_owned()),
        );
        match ev {
            WmEvent::InstanceReady { instance, .. } => instance,
            other => panic!("expected InstanceReady, got {other:?}"),
        }
    }

    #[test]
    fn suspending_races_stale_ack_cancel_timeout_and_close() {
        let mut reg = InstanceRegistry::new();
        let inst = spawn_one(&mut reg, 10, LaunchType::Multiton);
        assert!(reg.begin_suspend(&inst.instance_id).is_none());

        assert!(reg.set_suspendable(10, true));
        let (pid, req1, ev_susp) = reg.begin_suspend(&inst.instance_id).expect("suspend 1");
        assert_eq!(pid, 10);
        assert!(matches!(
            ev_susp,
            WmEvent::InstanceStateChanged {
                state: InstanceState::Suspending { suspend_req_id, .. },
                ..
            } if suspend_req_id == req1
        ));

        // Cancel suspension when user switches back -> reverts to Running(10).
        let (c_pid, c_req, _) = reg.cancel_suspend(&inst.instance_id).expect("cancel");
        assert_eq!((c_pid, c_req), (10, req1));

        // Start a fresh suspension V2; stale V1 ack MUST be ignored!
        let (_, req2, _) = reg.begin_suspend(&inst.instance_id).expect("suspend 2");
        assert_ne!(req1, req2);
        assert!(
            reg.acknowledge_suspend(&inst.instance_id, req1, true)
                .is_none(),
            "stale suspendReqId V1 must be ignored after V2 begins"
        );

        // `suspendable: false` / timeout reverts atomically to Running (never falls into Dormant).
        let (retired, ev_revert) = reg
            .acknowledge_suspend(&inst.instance_id, req2, false)
            .expect("reject suspend");
        assert!(retired.is_none());
        assert!(matches!(
            ev_revert,
            WmEvent::InstanceStateChanged {
                state: InstanceState::Running { ref pid },
                ..
            } if pid == "10"
        ));

        // Suspending + Launch/Open cancels suspension and reuses Running(10).
        assert!(reg.set_suspendable(10, true));
        let (_, req3, _) = reg.begin_suspend(&inst.instance_id).expect("suspend 3");
        let outcome = reg
            .activate_existing_on_open_or_launch(
                &inst.instance_id,
                None,
                LaunchOrigin::Launcher,
                Some("fg-2".to_owned()),
                Some(5),
            )
            .expect("cancel via open");
        assert!(matches!(
            outcome,
            MatchExistingOutcome::CancelledSuspend {
                pid: 10,
                cancelled_suspend_req_id,
                ..
            } if cancelled_suspend_req_id == req3
        ));

        // Suspending + Close kills pid, invalidates req, emits InstanceClosed.
        assert!(reg.set_suspendable(10, true));
        let (_, req4, _) = reg.begin_suspend(&inst.instance_id).expect("suspend 4");
        let (kill_pid, close_ev) = reg
            .close_instance(&inst.instance_id, InstanceCloseReason::UserClosed)
            .expect("close while suspending");
        assert_eq!(kill_pid, Some(10));
        assert!(matches!(
            close_ev,
            WmEvent::InstanceClosed {
                reason: InstanceCloseReason::UserClosed,
                ..
            }
        ));
        assert!(reg.is_pid_retired(10));
        assert!(
            reg.acknowledge_suspend(&inst.instance_id, req4, true)
                .is_none()
        );
    }

    #[test]
    fn dormant_single_flight_resume_focus_eligible_promotion_hide_and_tombstone() {
        let mut reg = InstanceRegistry::new();
        let inst = spawn_one(&mut reg, 20, LaunchType::Specified);
        assert!(reg.set_suspendable(20, true));
        let (_, req1, _) = reg.begin_suspend(&inst.instance_id).expect("suspend");
        let (retired, _) = reg
            .acknowledge_suspend(&inst.instance_id, req1, true)
            .expect("confirm dormant");
        assert_eq!(retired, Some(20));
        assert!(reg.is_pid_retired(20));

        // 1. Secondary pane flips visible with focusEligible=false -> no focus grant issued on complete.
        let VisibleResumeOutcome::Started { op_id: op1, .. } =
            reg.request_visible_resume(&inst.surface_id, false, None)
        else {
            panic!("expected Started");
        };
        // Duplicate visible flip coalesces onto same op_id (single-flight), upgrading focusEligible when authorized.
        let VisibleResumeOutcome::Coalesced {
            op_id: op1_dup,
            focus_eligible,
        } = reg.request_visible_resume(&inst.surface_id, true, Some(9))
        else {
            panic!("expected Coalesced");
        };
        assert_eq!(op1, op1_dup);
        assert!(focus_eligible);

        // Hiding unpromoted Resuming aborts cleanly back to Dormant.
        assert!(matches!(
            reg.on_surface_hidden(&inst.surface_id),
            HideDuringResumeOutcome::AbortedToDormant { op_id, .. } if op_id == op1
        ));
        assert_eq!(
            reg.get_by_instance(&inst.instance_id).expect("inst").state,
            InstanceState::Dormant
        );

        // 2. Resuming + Open/Launch promotion coalesces onto single-flight op, is immune to hide,
        //    and emits a single InstanceReady with new pid (old pid 20 can never resurrect!).
        let VisibleResumeOutcome::Started { op_id: op2, .. } =
            reg.request_visible_resume(&inst.surface_id, false, None)
        else {
            panic!("expected Started op2");
        };
        assert!(matches!(
            reg.activate_existing_on_open_or_launch(
                &inst.instance_id,
                Some("surf-files".to_owned()),
                LaunchOrigin::DerivedIntent,
                Some("fg-99".to_owned()),
                Some(12),
            ),
            Some(MatchExistingOutcome::CoalescedIntoResume { op_id, .. }) if op_id == op2
        ));
        assert_eq!(
            reg.on_surface_hidden(&inst.surface_id),
            HideDuringResumeOutcome::NoAbort
        );
        // Attempting to complete with retired old pid 20 MUST fail while leaving op2 active!
        assert!(matches!(
            reg.complete_resume(op2, 20, Some("fg-99".to_owned())),
            CompleteResumeOutcome::KillAbortedPid { new_pid: 20, .. }
        ));
        // Completing op2 with brand-new pid 21 -> single InstanceReady with Running(21)!
        let CompleteResumeOutcome::Running {
            event: ready_ev, ..
        } = reg.complete_resume(op2, 21, None)
        else {
            panic!("expected Running");
        };
        assert!(matches!(
            ready_ev,
            WmEvent::InstanceReady {
                ref instance,
                focus_grant: Some(ref g),
                ..
            } if instance.state == InstanceState::Running { pid: "21".to_owned() } && g == "fg-99"
        ));

        // 3. Resuming + Close tombstones op so straggler pid 22 is killed and never emits Running!
        assert!(reg.set_suspendable(21, true));
        let (_, req2, _) = reg.begin_suspend(&inst.instance_id).expect("suspend 21");
        reg.acknowledge_suspend(&inst.instance_id, req2, true)
            .expect("dormant 21");
        let VisibleResumeOutcome::Started { op_id: op4, .. } =
            reg.request_visible_resume(&inst.surface_id, false, None)
        else {
            panic!("expected op4");
        };
        let (kill_pid, close_ev) = reg
            .close_instance(&inst.instance_id, InstanceCloseReason::PermissionRevoked)
            .expect("close resuming");
        assert!(kill_pid.is_none());
        assert!(matches!(
            close_ev,
            WmEvent::InstanceClosed {
                reason: InstanceCloseReason::PermissionRevoked,
                ..
            }
        ));
        assert!(matches!(
            reg.complete_resume(op4, 22, None),
            CompleteResumeOutcome::KillAbortedPid {
                new_pid: 22,
                event: None
            }
        ));
        assert!(reg.is_pid_retired(22));
    }

    #[test]
    fn dormant_target_deleted_and_snapshot_wm_seq_monotonicity() {
        let mut reg = InstanceRegistry::new();
        let inst = spawn_one(&mut reg, 30, LaunchType::Specified);
        assert!(reg.set_suspendable(30, true));
        let (_, req, _) = reg.begin_suspend(&inst.instance_id).expect("susp");
        reg.acknowledge_suspend(&inst.instance_id, req, true)
            .expect("dormant");

        let snap = reg.snapshot();
        assert_eq!(snap.instances.len(), 1);
        assert_eq!(snap.instances[0].state, InstanceState::Dormant);
        let snap_seq = snap.wm_seq;

        let VisibleResumeOutcome::Started { op_id, .. } =
            reg.request_visible_resume(&inst.surface_id, false, None)
        else {
            panic!("expected op");
        };
        let close_ev = reg
            .fail_resume(op_id, InstanceCloseReason::TargetDeleted)
            .expect("closed on target deleted");
        assert!(close_ev.seq() > snap_seq);
        assert!(matches!(
            close_ev,
            WmEvent::InstanceClosed {
                reason: InstanceCloseReason::TargetDeleted,
                ..
            }
        ));
        assert!(reg.snapshot().instances.is_empty());
    }
}
