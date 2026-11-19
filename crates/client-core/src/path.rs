use crate::error::ClientError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedSpacePath {
    pub space_selector: Option<String>,
    pub segments: Vec<String>,
}

pub fn parse_space_path(raw: &str) -> Result<ParsedSpacePath, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::invalid_input("path must not be empty"));
    }
    let (space_selector, rest) = if let Some((sel, path)) = trimmed.split_once(':') {
        if sel.is_empty() {
            return Err(ClientError::invalid_input(
                "space prefix before ':' must not be empty",
            ));
        }
        (Some(sel.to_owned()), path)
    } else {
        (None, trimmed)
    };
    let segments = rest
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    for seg in &segments {
        if seg == "." || seg == ".." {
            return Err(ClientError::invalid_input(
                "relative '.' or '..' segments are not supported",
            ));
        }
    }
    Ok(ParsedSpacePath {
        space_selector,
        segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn parse_path_handles_selectors_and_root() {
        assert_eq!(
            parse_space_path("/notes/spec.txt").unwrap(),
            ParsedSpacePath {
                space_selector: None,
                segments: vec!["notes".into(), "spec.txt".into()],
            }
        );
        assert_eq!(
            parse_space_path("MySpace:/").unwrap(),
            ParsedSpacePath {
                space_selector: Some("MySpace".into()),
                segments: vec![],
            }
        );
        assert!(parse_space_path("").is_err());
        assert!(parse_space_path(":/a").is_err());
        assert!(parse_space_path("/a/../b").is_err());
    }
}
