//! Authoritative runtime stable logical instance (`InstanceId` / `SurfaceId`) two-state machine
//! (`Running { pid } | Dormant`), single-flight `ResumeOperation` coalescing, monotonic `wmSeq`
//! event ordering, and `SessionSnapshot` handoff for the global Session Workbench.

use std::collections::{BTreeMap, BTreeSet};

use peer_fabric::{AccessDomainId, ObjectId};
use serde::{Deserialize, Serialize};

use super::manifest::{DomainKind, LaunchType, PackageRef};
use super::open::OpenAction;

/// Stable logical instance identifier surviving suspension and resume until explicit close.
pub type InstanceId = String;

/// Stable primary view identifier (1:1 bound to an instance's `"main"` view).
pub type SurfaceId = String;

/// Monotonic single-flight resume operation identifier (internal coalescing token).
pub type ResumeOpId = u64;

/// Strictly two public logical instance states: `Running { pid }` or `Dormant`.
/// Applications persist draft state incrementally into `/var`; suspension directly retires the
/// process PID without an async L7 checkpoint handshake.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum InstanceState {
    Running { pid: String },
    Dormant,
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
    pub requested_action: OpenAction,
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

/// Internal single-flight resume operation state tracked by the runtime while a `Dormant`
/// instance spawns a replacement PID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResumeOperation {
    pub op_id: ResumeOpId,
    pub instance_id: InstanceId,
    pub focus_eligible: bool,
    pub seat_epoch: Option<u64>,
    pub promoted_to_ready: bool,
    pub promoted_source_surface: Option<SurfaceId>,
    pub promoted_origin: Option<LaunchOrigin>,
    pub promoted_focus_grant: Option<String>,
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
    /// Was `Dormant` with no in-flight resume — started single-flight promoted resume.
    StartedPromotedResume {
        instance_id: InstanceId,
        surface_id: SurfaceId,
        op_id: ResumeOpId,
        specified_target: Option<SpecifiedTargetMeta>,
    },
    /// Was `Dormant` with an active in-flight resume — coalesced & promoted onto existing `op_id`.
    CoalescedIntoResume {
        instance_id: InstanceId,
        surface_id: SurfaceId,
        op_id: ResumeOpId,
    },
}

/// Result of calling `request_visible_resume` when a `Dormant` surface becomes visible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VisibleResumeOutcome {
    /// Already `Running` or unknown.
    NoOp,
    /// Started a new single-flight resume for a `Dormant` instance.
    Started {
        op_id: ResumeOpId,
        instance_id: InstanceId,
        surface_id: SurfaceId,
        specified_target: Option<SpecifiedTargetMeta>,
    },
    /// Coalesced onto an already in-flight resume for this `Dormant` instance.
    Coalesced {
        op_id: ResumeOpId,
        focus_eligible: bool,
    },
}

/// Result of completing an async `ResumeOperation` with a newly spawned `pid`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompleteResumeOutcome {
    /// Completed normally into `Running { pid }`.
    Running {
        event: WmEvent,
        should_issue_focus_grant: bool,
        seat_epoch: Option<u64>,
    },
    /// Operation was tombstoned mid-flight (e.g. `Close` / revoke) or stale — caller MUST kill `new_pid` immediately.
    KillAbortedPid {
        new_pid: u64,
        event: Option<WmEvent>,
    },
}

/// Result of `on_surface_hidden` while a `Dormant` instance has an in-flight resume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HideDuringResumeOutcome {
    /// No in-flight resume or promoted by explicit Open/Launch (immune to hide abort).
    NoAbort,
    /// Unpromoted resume aborted before new pid arrived; instance stays `Dormant`.
    Aborted { op_id: ResumeOpId },
}

/// Authoritative per-session runtime instance state machine (`Running { pid } | Dormant`).
#[derive(Debug, Default)]
pub struct InstanceRegistry {
    wm_seq: u64,
    next_instance_num: u64,
    next_resume_op: ResumeOpId,
    instances: BTreeMap<InstanceId, InstanceEntry>,
    surface_to_instance: BTreeMap<SurfaceId, InstanceId>,
    pid_to_instance: BTreeMap<u64, InstanceId>,
    /// Dead PIDs are permanently retired so stale PIDs can never resurrect an instance.
    retired_pids: BTreeSet<u64>,
    /// Active single-flight resume operations keyed by `op_id`.
    active_resumes: BTreeMap<ResumeOpId, ResumeOperation>,
    /// Secondary index: at most one in-flight resume per `Dormant` instance.
    instance_to_resume: BTreeMap<InstanceId, ResumeOpId>,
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
    /// (`Running` or `Dormant`).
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
            InstanceState::Dormant => {
                if let Some(&op_id) = self.instance_to_resume.get(instance_id) {
                    let surface_id = self.instances.get(instance_id)?.meta.surface_id.clone();
                    if let Some(op) = self.active_resumes.get_mut(&op_id) {
                        op.promoted_to_ready = true;
                        op.focus_eligible = true;
                        op.seat_epoch = seat_epoch;
                        op.promoted_source_surface = source_surface;
                        op.promoted_origin = Some(launch_origin);
                        op.promoted_focus_grant = focus_grant;
                    }
                    return Some(MatchExistingOutcome::CoalescedIntoResume {
                        instance_id: instance_id.to_owned(),
                        surface_id,
                        op_id,
                    });
                }
                self.next_resume_op = self.next_resume_op.saturating_add(1);
                let op_id = self.next_resume_op;
                let (surface_id, specified_target) = {
                    let entry = self.instances.get(instance_id)?;
                    (
                        entry.meta.surface_id.clone(),
                        entry.specified_target.clone(),
                    )
                };
                self.instance_to_resume
                    .insert(instance_id.to_owned(), op_id);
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
                    },
                );
                Some(MatchExistingOutcome::StartedPromotedResume {
                    instance_id: instance_id.to_owned(),
                    surface_id,
                    op_id,
                    specified_target,
                })
            }
        }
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

    /// Directly suspends a `Running { pid }` instance into `Dormant`, retiring its PID atomically.
    pub fn suspend_instance(&mut self, instance_id: &str) -> Option<(u64, WmEvent)> {
        let (retired_pid, surface_id) = {
            let entry = self.instances.get_mut(instance_id)?;
            let InstanceState::Running { .. } = entry.meta.state else {
                return None;
            };
            let pid = entry.active_pid.take()?;
            entry.meta.state = InstanceState::Dormant;
            (pid, entry.meta.surface_id.clone())
        };
        self.pid_to_instance.remove(&retired_pid);
        self.retired_pids.insert(retired_pid);
        let seq = self.next_seq();
        Some((
            retired_pid,
            WmEvent::InstanceStateChanged {
                seq,
                instance_id: instance_id.to_owned(),
                surface_id,
                state: InstanceState::Dormant,
                focus_grant: None,
            },
        ))
    }

    /// Triggered when a `Dormant` surface flips to `visible: true` in a committed frame.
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
                if let Some(&op_id) = self.instance_to_resume.get(&instance_id) {
                    let effective_eligible = if let Some(op) = self.active_resumes.get_mut(&op_id) {
                        if focus_eligible {
                            op.focus_eligible = true;
                            op.seat_epoch = seat_epoch;
                        }
                        op.focus_eligible
                    } else {
                        false
                    };
                    return VisibleResumeOutcome::Coalesced {
                        op_id,
                        focus_eligible: effective_eligible,
                    };
                }
                self.next_resume_op = self.next_resume_op.saturating_add(1);
                let op_id = self.next_resume_op;
                let specified_target = self
                    .instances
                    .get(&instance_id)
                    .and_then(|e| e.specified_target.clone());
                self.instance_to_resume.insert(instance_id.clone(), op_id);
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
                    },
                );
                VisibleResumeOutcome::Started {
                    op_id,
                    instance_id,
                    surface_id: surface_id.to_owned(),
                    specified_target,
                }
            }
            InstanceState::Running { .. } => VisibleResumeOutcome::NoOp,
        }
    }

    /// Triggered when a surface flips to `visible: false` while a `ResumeOperation` is in flight.
    pub fn on_surface_hidden(&mut self, surface_id: &str) -> HideDuringResumeOutcome {
        let Some(instance_id) = self.surface_to_instance.get(surface_id).cloned() else {
            return HideDuringResumeOutcome::NoAbort;
        };
        let Some(&op_id) = self.instance_to_resume.get(&instance_id) else {
            return HideDuringResumeOutcome::NoAbort;
        };
        let Some(op) = self.active_resumes.get(&op_id) else {
            self.instance_to_resume.remove(&instance_id);
            return HideDuringResumeOutcome::NoAbort;
        };
        if op.promoted_to_ready {
            // Promoted Open/Launch resumes are immune to prior hide cancellation.
            return HideDuringResumeOutcome::NoAbort;
        }
        self.active_resumes.remove(&op_id);
        self.instance_to_resume.remove(&instance_id);
        HideDuringResumeOutcome::Aborted { op_id }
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
        if self.instance_to_resume.get(&op.instance_id) == Some(&op_id) {
            self.instance_to_resume.remove(&op.instance_id);
        }
        let Some(entry) = self.instances.get_mut(&op.instance_id) else {
            self.retired_pids.insert(new_pid);
            return CompleteResumeOutcome::KillAbortedPid {
                new_pid,
                event: None,
            };
        };
        if entry.meta.state != InstanceState::Dormant {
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

    /// Fails a `ResumeOperation` by atomically closing the logical instance and emitting `InstanceClosed`.
    pub fn fail_resume(
        &mut self,
        op_id: ResumeOpId,
        reason: InstanceCloseReason,
    ) -> Option<WmEvent> {
        let op = self.active_resumes.remove(&op_id)?;
        if self.instance_to_resume.get(&op.instance_id) == Some(&op_id) {
            self.instance_to_resume.remove(&op.instance_id);
        }
        self.close_instance(&op.instance_id, reason)
            .map(|(_, ev)| ev)
    }

    /// Atomically closes a logical instance in either state (`Running` or `Dormant`).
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
        if let Some(op_id) = self.instance_to_resume.remove(instance_id) {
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
        PackageRef::bundled("sys.markdown")
    }

    fn spawn_one(reg: &mut InstanceRegistry, pid: u64, launch_type: LaunchType) -> InstanceMeta {
        let ev = reg.register_new_running(
            pid,
            "aa".repeat(32),
            DomainKind::Space,
            &pkg(),
            "sys.markdown".to_owned(),
            "main".to_owned(),
            "Notes".to_owned(),
            None,
            launch_type,
            None,
            None,
            LaunchOrigin::Launcher,
            None,
        );
        match ev {
            WmEvent::InstanceReady { instance, .. } => instance,
            _ => panic!("expected InstanceReady"),
        }
    }

    #[test]
    fn direct_two_state_suspend_retires_pid_atomically() {
        let mut reg = InstanceRegistry::new();
        let inst = spawn_one(&mut reg, 10, LaunchType::Singleton);

        let (retired_pid, ev_dormant) = reg
            .suspend_instance(&inst.instance_id)
            .expect("direct suspend");
        assert_eq!(retired_pid, 10);
        assert!(reg.is_pid_retired(10));
        assert!(matches!(
            ev_dormant,
            WmEvent::InstanceStateChanged {
                state: InstanceState::Dormant,
                ..
            }
        ));
        assert!(reg.suspend_instance(&inst.instance_id).is_none());
    }

    #[test]
    fn single_flight_resume_promotion_hide_and_tombstone_close() {
        let mut reg = InstanceRegistry::new();
        let inst = spawn_one(&mut reg, 20, LaunchType::Singleton);
        let (retired, _) = reg.suspend_instance(&inst.instance_id).expect("suspend");
        assert_eq!(retired, 20);

        // 1. Visible secondary pane starts unpromoted single-flight resume (focus_eligible = false).
        let VisibleResumeOutcome::Started { op_id: op1, .. } =
            reg.request_visible_resume(&inst.surface_id, false, None)
        else {
            panic!("expected Started");
        };
        assert_eq!(
            reg.get_by_instance(&inst.instance_id).unwrap().state,
            InstanceState::Dormant
        );
        // Coalesce second visible request cleanly onto op1.
        assert_eq!(
            reg.request_visible_resume(&inst.surface_id, false, None),
            VisibleResumeOutcome::Coalesced {
                op_id: op1,
                focus_eligible: false,
            }
        );
        // Hiding unpromoted resume aborts cleanly and instance remains Dormant.
        assert_eq!(
            reg.on_surface_hidden(&inst.surface_id),
            HideDuringResumeOutcome::Aborted { op_id: op1 }
        );
        assert_eq!(
            reg.get_by_instance(&inst.instance_id).unwrap().state,
            InstanceState::Dormant
        );

        // 2. Open/Launch promotion coalesces onto single-flight op, is immune to hide,
        //    and emits a single InstanceReady upon completion with new pid 21 (never reusing 20).
        let VisibleResumeOutcome::Started { op_id: op2, .. } =
            reg.request_visible_resume(&inst.surface_id, false, None)
        else {
            panic!("expected Started op2");
        };
        let promoted = reg
            .activate_existing_on_open_or_launch(
                &inst.instance_id,
                Some("surf-files".to_owned()),
                LaunchOrigin::DerivedIntent,
                Some("fg-99".to_owned()),
                Some(7),
            )
            .expect("coalesce promote");
        assert_eq!(
            promoted,
            MatchExistingOutcome::CoalescedIntoResume {
                instance_id: inst.instance_id.clone(),
                surface_id: inst.surface_id.clone(),
                op_id: op2,
            }
        );
        assert_eq!(
            reg.on_surface_hidden(&inst.surface_id),
            HideDuringResumeOutcome::NoAbort
        );
        // Straggler completion for already-aborted op1 MUST kill pid 20.
        assert!(matches!(
            reg.complete_resume(op1, 20, None),
            CompleteResumeOutcome::KillAbortedPid { new_pid: 20, .. }
        ));
        // Promoted op2 completes cleanly with fresh pid 21 and preserves focus grant + seat epoch.
        let CompleteResumeOutcome::Running {
            event,
            should_issue_focus_grant,
            seat_epoch,
        } = reg.complete_resume(op2, 21, None)
        else {
            panic!("expected Running");
        };
        assert!(should_issue_focus_grant);
        assert_eq!(seat_epoch, Some(7));
        assert!(matches!(
            event,
            WmEvent::InstanceReady {
                focus_grant: Some(ref g),
                ..
            } if g == "fg-99"
        ));

        // 3. Close during in-flight resume tombstones op so straggler pid 22 is killed!
        reg.suspend_instance(&inst.instance_id).expect("suspend 21");
        let VisibleResumeOutcome::Started { op_id: op4, .. } =
            reg.request_visible_resume(&inst.surface_id, true, Some(9))
        else {
            panic!("expected Started op4");
        };
        let (active_pid, close_ev) = reg
            .close_instance(&inst.instance_id, InstanceCloseReason::UserClosed)
            .expect("close dormant resuming");
        assert_eq!(active_pid, None);
        assert!(matches!(close_ev, WmEvent::InstanceClosed { .. }));
        assert_eq!(
            reg.complete_resume(op4, 22, Some("fg-late".to_owned())),
            CompleteResumeOutcome::KillAbortedPid {
                new_pid: 22,
                event: None,
            }
        );
        assert!(reg.is_pid_retired(22));
    }

    #[test]
    fn fail_resume_and_snapshot_preserve_monotonic_wm_seq() {
        let mut reg = InstanceRegistry::new();
        let inst = spawn_one(&mut reg, 30, LaunchType::Multiton);
        let seq1 = reg.wm_seq();
        reg.suspend_instance(&inst.instance_id).expect("suspend");
        let VisibleResumeOutcome::Started { op_id, .. } =
            reg.request_visible_resume(&inst.surface_id, true, Some(4))
        else {
            panic!("expected started");
        };
        let fail_ev = reg
            .fail_resume(op_id, InstanceCloseReason::TargetDeleted)
            .expect("fail resume closes instance");
        assert!(fail_ev.seq() > seq1);
        assert!(matches!(
            fail_ev,
            WmEvent::InstanceClosed {
                reason: InstanceCloseReason::TargetDeleted,
                ..
            }
        ));
        let snap = reg.snapshot();
        assert_eq!(snap.wm_seq, fail_ev.seq());
        assert!(snap.instances.is_empty());
    }
}
