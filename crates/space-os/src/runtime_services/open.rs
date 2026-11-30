use serde::{Deserialize, Serialize};

use super::bindings::{BindingEntry, BindingMatchKind, BindingScope};
use super::content_type::ContentTypeInfo;
use super::manifest::{
    CONTRACT_SURFACE_WM, FileHandlerSpec, LocalizedText, resolve_localized_text,
};
use super::package::PackageSummary;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpenAction {
    View,
    Edit,
}

impl OpenAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Edit => "edit",
        }
    }
}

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
    pub name: LocalizedText,
    pub icon_data_url: Option<String>,
    pub handler_id: String,
    pub tier: MatchTier,
    pub match_reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageTargetRef {
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OpenDecision {
    AutoLaunch(PackageTargetRef),
    Choose,
    NoHandler,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActiveOpenPreference {
    pub scope: BindingScope,
    pub target: PackageTargetRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenResolution {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: OpenAction,
    pub writable: bool,
    pub decision: OpenDecision,
    pub active_pref: Option<ActiveOpenPreference>,
    pub candidates: Vec<OpenHandlerCandidate>,
}

fn match_handler_tier(
    handler: &FileHandlerSpec,
    content: &ContentTypeInfo,
    action: OpenAction,
) -> Option<(MatchTier, String)> {
    let action_str = action.as_str();
    if !handler.actions.is_empty() && !handler.actions.iter().any(|a| a == action_str) {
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

#[derive(Clone, Debug)]
pub struct OpenResolveRequest<'a> {
    pub path: &'a str,
    pub file_name: &'a str,
    pub content: &'a ContentTypeInfo,
    pub action: OpenAction,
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

pub fn resolve_open_candidates(
    installed: &[PackageSummary],
    bindings: &[BindingEntry],
    req: &OpenResolveRequest<'_>,
) -> OpenResolution {
    let content = req.content;
    let action = req.action;
    let mut candidates = Vec::new();
    for pkg in installed {
        if pkg.provides.iter().any(|p| p == CONTRACT_SURFACE_WM) && pkg.file_handlers.is_empty() {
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
                handler_id,
                tier,
                match_reason,
            });
        }
    }

    candidates.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| {
                resolve_localized_text(&a.name, "en").cmp(resolve_localized_text(&b.name, "en"))
            })
            .then_with(|| a.app_id.cmp(&b.app_id))
            .then_with(|| a.source_space_hex.cmp(&b.source_space_hex))
    });

    let mime_family = content
        .mime
        .split_once('/')
        .map(|(f, _)| format!("{f}/*"))
        .unwrap_or_default();

    let mut active_pref: Option<ActiveOpenPreference> = None;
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
                active_pref = Some(ActiveOpenPreference {
                    scope,
                    target: PackageTargetRef {
                        app_id: cand.app_id.clone(),
                        source_space_hex: cand.source_space_hex.clone(),
                    },
                });
                break;
            }
        }
        if active_pref.is_some() {
            break;
        }
    }

    let decision = if candidates.is_empty() {
        OpenDecision::NoHandler
    } else if req.force_chooser {
        OpenDecision::Choose
    } else if let Some(ref pref) = active_pref {
        OpenDecision::AutoLaunch(pref.target.clone())
    } else {
        let exact_matches: Vec<&OpenHandlerCandidate> = candidates
            .iter()
            .filter(|c| c.tier == MatchTier::Exact)
            .collect();
        if exact_matches.len() == 1 {
            OpenDecision::AutoLaunch(PackageTargetRef {
                app_id: exact_matches[0].app_id.clone(),
                source_space_hex: exact_matches[0].source_space_hex.clone(),
            })
        } else {
            let non_fallback: Vec<&OpenHandlerCandidate> = candidates
                .iter()
                .filter(|c| c.tier != MatchTier::Fallback)
                .collect();
            if non_fallback.len() == 1 {
                OpenDecision::AutoLaunch(PackageTargetRef {
                    app_id: non_fallback[0].app_id.clone(),
                    source_space_hex: non_fallback[0].source_space_hex.clone(),
                })
            } else {
                OpenDecision::Choose
            }
        }
    };

    OpenResolution {
        path: req.path.to_owned(),
        file_name: req.file_name.to_owned(),
        mime: content.mime.clone(),
        extension: content.extension.clone(),
        action,
        writable: req.writable,
        decision,
        active_pref,
        candidates,
    }
}
