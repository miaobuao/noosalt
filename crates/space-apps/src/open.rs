use serde::{Deserialize, Serialize};

use crate::bindings::{BindingEntry, BindingMatchKind, BindingScope};
use crate::content_type::ContentTypeInfo;
use crate::manifest::{CONTRACT_SURFACE_DESKTOP, FileHandlerSpec};
use crate::package::PackageSummary;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum MatchTier {
    Exact,
    Family,
    Fallback,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenHandlerCandidate {
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub built_in: bool,
    pub handler_id: String,
    pub tier: MatchTier,
    pub match_reason: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OpenDecisionKind {
    AutoLaunch,
    Choose,
    NoHandler,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenResolution {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: String,
    pub writable: bool,
    pub decision: OpenDecisionKind,
    pub auto_app_id: Option<String>,
    #[serde(default)]
    pub auto_source_space_hex: Option<String>,
    pub active_pref_scope: Option<BindingScope>,
    pub active_pref_app_id: Option<String>,
    #[serde(default)]
    pub active_pref_source_space_hex: Option<String>,
    pub candidates: Vec<OpenHandlerCandidate>,
}

fn match_handler_tier(
    handler: &FileHandlerSpec,
    content: &ContentTypeInfo,
    action: &str,
) -> Option<(MatchTier, String)> {
    if !handler.actions.is_empty() && !handler.actions.iter().any(|a| a == action) {
        return None;
    }

    if !content.extension.is_empty() && handler.extensions.iter().any(|e| e == &content.extension) {
        return Some((MatchTier::Exact, format!("extension:{}", content.extension)));
    }

    if handler.mime_types.iter().any(|m| m == &content.mime) {
        return Some((MatchTier::Exact, format!("mime:{}", content.mime)));
    }

    if let Some((family, _)) = content.mime.split_once('/') {
        let family_glob = format!("{family}/*");
        if handler.mime_types.iter().any(|m| m == &family_glob) {
            return Some((MatchTier::Family, format!("family:{family_glob}")));
        }
    }

    if handler.mime_types.iter().any(|m| m == "*/*") {
        return Some((MatchTier::Fallback, "fallback:*/*".to_owned()));
    }

    None
}

/// Parameters describing an open-target resolution request.
#[derive(Clone, Debug)]
pub struct OpenResolveRequest<'a> {
    pub path: &'a str,
    pub file_name: &'a str,
    pub content: &'a ContentTypeInfo,
    pub action: &'a str,
    pub writable: bool,
    pub force_chooser: bool,
}

fn find_candidate_for_binding<'a>(
    candidates: &'a [OpenHandlerCandidate],
    binding: &BindingEntry,
) -> Option<&'a OpenHandlerCandidate> {
    if let Some(ref target_src) = binding.target_source_space_hex {
        return candidates.iter().find(|c| {
            c.app_id == binding.target_package_id
                && c.source_space_hex.as_deref() == Some(target_src.as_str())
        });
    }
    if let Some(builtin) = candidates
        .iter()
        .find(|c| c.app_id == binding.target_package_id && c.source_space_hex.is_none())
    {
        return Some(builtin);
    }
    let matches: Vec<&OpenHandlerCandidate> = candidates
        .iter()
        .filter(|c| c.app_id == binding.target_package_id)
        .collect();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

/// Match ONLY installed packages against kernel-verified content metadata.
/// Enforces specificity tiers (Exact > Family > Fallback), ignores any caller or
/// package priority hints, and ensures Fallback handlers never auto-launch silently.
pub fn resolve_open_candidates(
    installed: &[PackageSummary],
    bindings: &[BindingEntry],
    req: &OpenResolveRequest<'_>,
) -> OpenResolution {
    let content = req.content;
    let action = req.action;
    let mut candidates = Vec::new();
    for pkg in installed {
        if pkg.provides.iter().any(|p| p == CONTRACT_SURFACE_DESKTOP)
            && pkg.file_handlers.is_empty()
        {
            continue;
        }
        let mut best: Option<(MatchTier, String, String)> = None;
        for handler in &pkg.file_handlers {
            if let Some((tier, reason)) = match_handler_tier(handler, content, action) {
                let replace = best
                    .as_ref()
                    .is_none_or(|(prev_tier, _, _)| tier < *prev_tier);
                if replace {
                    best = Some((tier, handler.id.clone(), reason));
                }
            }
        }
        if let Some((tier, handler_id, match_reason)) = best {
            candidates.push(OpenHandlerCandidate {
                app_id: pkg.app_id.clone(),
                source_space_hex: pkg.source_space_hex.clone(),
                name: pkg.name.clone(),
                icon_data_url: pkg.icon_data_url.clone(),
                accent: pkg.accent.clone(),
                built_in: pkg.built_in,
                handler_id,
                tier,
                match_reason,
            });
        }
    }

    candidates.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.app_id.cmp(&b.app_id))
            .then_with(|| a.source_space_hex.cmp(&b.source_space_hex))
    });

    let mime_family = content
        .mime
        .split_once('/')
        .map(|(f, _)| format!("{f}/*"))
        .unwrap_or_default();

    let mut matched_pref: Option<(BindingScope, String, Option<String>)> = None;
    for scope in [BindingScope::Space, BindingScope::Global] {
        let keys: Vec<(BindingMatchKind, &str)> = [
            (!content.extension.is_empty())
                .then_some((BindingMatchKind::Extension, content.extension.as_str())),
            Some((BindingMatchKind::MimeExact, content.mime.as_str())),
            (!mime_family.is_empty())
                .then_some((BindingMatchKind::MimeFamily, mime_family.as_str())),
        ]
        .into_iter()
        .flatten()
        .collect();

        for (kind, key) in keys {
            if let Some(binding) = bindings
                .iter()
                .find(|p| p.scope == scope && p.match_kind == kind && p.key == key)
                && let Some(cand) = find_candidate_for_binding(&candidates, binding)
            {
                matched_pref = Some((scope, cand.app_id.clone(), cand.source_space_hex.clone()));
                break;
            }
        }
        if matched_pref.is_some() {
            break;
        }
    }

    let (active_pref_scope, active_pref_app_id, active_pref_source_space_hex) = match matched_pref {
        Some((s, app, src)) => (Some(s), Some(app), src),
        None => (None, None, None),
    };

    let (decision, auto_app_id, auto_source_space_hex) = if candidates.is_empty() {
        (OpenDecisionKind::NoHandler, None, None)
    } else if req.force_chooser {
        (OpenDecisionKind::Choose, None, None)
    } else if let Some(ref pref_app) = active_pref_app_id {
        (
            OpenDecisionKind::AutoLaunch,
            Some(pref_app.clone()),
            active_pref_source_space_hex.clone(),
        )
    } else {
        let exact_matches: Vec<&OpenHandlerCandidate> = candidates
            .iter()
            .filter(|c| c.tier == MatchTier::Exact)
            .collect();
        if exact_matches.len() == 1 {
            (
                OpenDecisionKind::AutoLaunch,
                Some(exact_matches[0].app_id.clone()),
                exact_matches[0].source_space_hex.clone(),
            )
        } else {
            let non_fallback: Vec<&OpenHandlerCandidate> = candidates
                .iter()
                .filter(|c| c.tier != MatchTier::Fallback)
                .collect();
            if non_fallback.len() == 1 {
                (
                    OpenDecisionKind::AutoLaunch,
                    Some(non_fallback[0].app_id.clone()),
                    non_fallback[0].source_space_hex.clone(),
                )
            } else {
                (OpenDecisionKind::Choose, None, None)
            }
        }
    };

    OpenResolution {
        path: req.path.to_owned(),
        file_name: req.file_name.to_owned(),
        mime: content.mime.clone(),
        extension: content.extension.clone(),
        action: action.to_owned(),
        writable: req.writable,
        decision,
        auto_app_id,
        auto_source_space_hex,
        active_pref_scope,
        active_pref_app_id,
        active_pref_source_space_hex,
        candidates,
    }
}

#[cfg(test)]
mod tests {
    use crate::manifest::LaunchMode;
    use crate::package::PackageInstallStatus;

    use super::*;

    fn pkg_with_handlers(
        id: &str,
        built_in: bool,
        handlers: Vec<FileHandlerSpec>,
    ) -> PackageSummary {
        PackageSummary {
            app_id: id.to_owned(),
            source_space_hex: None,
            name: id.to_owned(),
            version: "1".to_owned(),
            entry: "index.html".to_owned(),
            icon_data_url: None,
            accent: None,
            description: None,
            ui_kit: true,
            launch_mode: LaunchMode::MultiInstance,
            built_in,
            availability: crate::package::PackageAvailabilityScope::Global,
            source_path: format!("/apps/{id}"),
            install_status: if built_in {
                PackageInstallStatus::BuiltIn
            } else {
                PackageInstallStatus::Installed
            },
            installed_hash_hex: None,
            source_hash_hex: Some("00".to_owned()),
            requested_mounts: Vec::new(),
            approved_mounts: Vec::new(),
            requested_capabilities: Vec::new(),
            approved_capabilities: Vec::new(),
            file_handlers: handlers,
            services: Vec::new(),
            provides: Vec::new(),
            units: Vec::new(),
        }
    }

    #[test]
    fn fallback_never_auto_launches_and_space_binding_overrides_global() {
        let fallback_only = vec![pkg_with_handlers(
            "u.test.hex-viewer",
            false,
            vec![FileHandlerSpec {
                id: "any".into(),
                actions: vec!["view".into()],
                mime_types: vec!["*/*".into()],
                extensions: Vec::new(),
            }],
        )];
        let content = ContentTypeInfo {
            mime: "application/octet-stream".into(),
            extension: ".bin".into(),
        };
        let res = resolve_open_candidates(
            &fallback_only,
            &[],
            &OpenResolveRequest {
                path: "/space/blob.bin",
                file_name: "blob.bin",
                content: &content,
                action: "view",
                writable: false,
                force_chooser: false,
            },
        );
        assert_eq!(res.decision, OpenDecisionKind::Choose);
        assert_eq!(res.auto_app_id, None);

        let two_editors = vec![
            pkg_with_handlers(
                "com.noosalt.text-editor",
                true,
                vec![FileHandlerSpec {
                    id: "te".into(),
                    actions: vec!["edit".into()],
                    mime_types: vec!["text/*".into()],
                    extensions: vec![".md".into()],
                }],
            ),
            pkg_with_handlers(
                "u.test.md-pro",
                false,
                vec![FileHandlerSpec {
                    id: "mp".into(),
                    actions: vec!["edit".into()],
                    mime_types: vec!["text/markdown".into()],
                    extensions: vec![".md".into()],
                }],
            ),
        ];
        let bindings = vec![
            BindingEntry {
                scope: BindingScope::Global,
                match_kind: BindingMatchKind::Extension,
                key: ".md".into(),
                target_package_id: "com.noosalt.text-editor".into(),
                target_source_space_hex: None,
                target_unit_id: None,
            },
            BindingEntry {
                scope: BindingScope::Space,
                match_kind: BindingMatchKind::Extension,
                key: ".md".into(),
                target_package_id: "u.test.md-pro".into(),
                target_source_space_hex: None,
                target_unit_id: None,
            },
        ];
        let md_content = ContentTypeInfo {
            mime: "text/markdown".into(),
            extension: ".md".into(),
        };
        let chosen = resolve_open_candidates(
            &two_editors,
            &bindings,
            &OpenResolveRequest {
                path: "/space/notes.md",
                file_name: "notes.md",
                content: &md_content,
                action: "edit",
                writable: true,
                force_chooser: false,
            },
        );
        assert_eq!(chosen.decision, OpenDecisionKind::AutoLaunch);
        assert_eq!(chosen.auto_app_id.as_deref(), Some("u.test.md-pro"));
        assert_eq!(chosen.active_pref_scope, Some(BindingScope::Space));
    }

    #[test]
    fn unique_exact_handler_auto_launches_over_family_handler() {
        let installed = vec![
            pkg_with_handlers(
                "com.noosalt.markdown",
                true,
                vec![FileHandlerSpec {
                    id: "md".into(),
                    actions: vec!["view".into(), "edit".into()],
                    mime_types: vec!["text/markdown".into()],
                    extensions: vec![".md".into(), ".markdown".into()],
                }],
            ),
            pkg_with_handlers(
                "com.noosalt.text-editor",
                true,
                vec![FileHandlerSpec {
                    id: "te".into(),
                    actions: vec!["view".into(), "edit".into()],
                    mime_types: vec!["text/*".into()],
                    extensions: vec![".txt".into(), ".rs".into()],
                }],
            ),
        ];
        let md_content = ContentTypeInfo {
            mime: "text/markdown".into(),
            extension: ".md".into(),
        };
        let auto = resolve_open_candidates(
            &installed,
            &[],
            &OpenResolveRequest {
                path: "/space/README.md",
                file_name: "README.md",
                content: &md_content,
                action: "edit",
                writable: true,
                force_chooser: false,
            },
        );
        assert_eq!(auto.decision, OpenDecisionKind::AutoLaunch);
        assert_eq!(auto.auto_app_id.as_deref(), Some("com.noosalt.markdown"));
        assert_eq!(auto.candidates.len(), 2);

        let chooser = resolve_open_candidates(
            &installed,
            &[],
            &OpenResolveRequest {
                path: "/space/README.md",
                file_name: "README.md",
                content: &md_content,
                action: "edit",
                writable: true,
                force_chooser: true,
            },
        );
        assert_eq!(chooser.decision, OpenDecisionKind::Choose);
        assert_eq!(chooser.candidates.len(), 2);
    }
}
