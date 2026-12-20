//! Port of `lib/domain/backend_endpoints.dart`.
//!
//! The parser service now shares the search backend's domain and identity.
//! Exact legacy addresses can survive in cached remote configuration files.

pub struct BackendEndpoints;

impl BackendEndpoints {
    pub const SEARCH: &'static str = "https://pan.dr7786.top";
    pub const PARSER: &'static str = "https://pan.dr7786.top";
    pub const LEGACY_PARSER: &'static str = "http://39.102.115.36:5173";

    pub fn parser_url(value: &str) -> String {
        let clean = value.trim();
        if let Ok(uri) = url::Url::parse(clean) {
            let query_empty = uri.query().map(|q| q.is_empty()).unwrap_or(true);
            let fragment_empty = uri.fragment().map(|f| f.is_empty()).unwrap_or(true);
            if uri.scheme() == "http"
                && uri.host_str() == Some("39.102.115.36")
                && uri.port() == Some(5173)
                && uri.username().is_empty()
                && uri.password().is_none()
                && query_empty
                && fragment_empty
                && (uri.path().is_empty() || uri.path() == "/")
            {
                return Self::PARSER.to_string();
            }
        }
        clean.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::BackendEndpoints;

    #[test]
    fn rewrites_legacy_parser_urls() {
        assert_eq!(
            BackendEndpoints::parser_url("http://39.102.115.36:5173/"),
            "https://pan.dr7786.top"
        );
        assert_eq!(
            BackendEndpoints::parser_url("http://39.102.115.36:5173/custom"),
            "http://39.102.115.36:5173/custom"
        );
    }
}
