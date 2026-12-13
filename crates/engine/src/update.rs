//! Looks for a newer version in the project's GitHub releases. Nothing is
//! downloaded or installed, and nothing about the computer is sent.

const LATEST: &str = "https://api.github.com/repos/PsickOSSH/Aftermath/releases/latest";
pub const RELEASES_PAGE: &str = "https://github.com/PsickOSSH/Aftermath/releases";

/// The version of this program.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Without the leading "v".
    pub version: String,
    pub title: String,
    pub notes: String,
    /// The release's page, where the installer can be downloaded.
    pub url: String,
}

impl Release {
    pub fn is_newer(&self) -> bool {
        is_newer(&self.version, CURRENT_VERSION)
    }
}

/// The latest published release, or `None` if there is none.
pub fn latest() -> Result<Option<Release>, String> {
    let response = ureq::get(LATEST)
        // GitHub refuses requests without a user agent.
        .header("User-Agent", "Aftermath")
        .header("Accept", "application/vnd.github+json")
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .build()
        .call();
    match response {
        Ok(mut response) => {
            let body = response
                .body_mut()
                .read_to_string()
                .map_err(|e| e.to_string())?;
            parse(&body).map(Some)
        }
        Err(ureq::Error::StatusCode(404)) => Ok(None),
        Err(ureq::Error::StatusCode(403 | 429)) => Err(tr!(
            "GitHub is limiting requests, try again later",
            "GitHub limite les requêtes, réessaie plus tard",
            "GitHub está limitando las consultas, inténtalo más tarde",
            "GitHub begrenzt die Anfragen, versuche es später erneut"
        )),
        Err(e) => Err(e.to_string()),
    }
}

fn parse(json: &str) -> Result<Release, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let text = |name: &str| value[name].as_str().unwrap_or("").to_string();
    let tag = text("tag_name");
    if numbers(&tag).is_none() {
        return Err(tr!(
            "unexpected response",
            "réponse inattendue",
            "respuesta inesperada",
            "unerwartete Antwort"
        ));
    }
    // Only ever send the user to this project's own pages.
    let url = text("html_url");
    let url = if url.starts_with(&format!("{RELEASES_PAGE}/")) {
        url
    } else {
        RELEASES_PAGE.to_string()
    };
    Ok(Release {
        version: tag.trim_start_matches(['v', 'V']).to_string(),
        title: text("name"),
        notes: text("body").replace('\r', ""),
        url,
    })
}

/// "v1.2.3" -> [1, 2, 3]. A suffix such as "-beta" is ignored.
fn numbers(version: &str) -> Option<[u64; 3]> {
    let version = version.trim().trim_start_matches(['v', 'V']);
    let version = version.split(['-', '+']).next()?;
    let mut result = [0; 3];
    let mut parts = version.split('.');
    for (i, part) in parts.by_ref().take(3).enumerate() {
        result[i] = part.parse().ok()?;
    }
    parts.next().is_none().then_some(result)
}

fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((numbers(candidate), numbers(current)), (Some(a), Some(b)) if a > b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_version_numbers() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0", "0.9.0"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("nightly", "0.1.0"));
    }

    #[test]
    fn reads_a_release() {
        let json = r#"{"tag_name":"v9.0.0","name":"Big one","body":"- a\r\n- b",
            "html_url":"https://github.com/PsickOSSH/Aftermath/releases/tag/v9.0.0"}"#;
        let release = parse(json).unwrap();
        assert_eq!(release.version, "9.0.0");
        assert_eq!(release.notes, "- a\n- b");
        assert!(release.url.ends_with("/tag/v9.0.0"));
        assert!(release.is_newer());
    }

    #[test]
    fn a_foreign_link_is_replaced() {
        let json = r#"{"tag_name":"v9.0.0","html_url":"https://example.com/setup.exe"}"#;
        assert_eq!(parse(json).unwrap().url, RELEASES_PAGE);
        assert!(parse(r#"{"message":"Not Found"}"#).is_err());
    }
}
