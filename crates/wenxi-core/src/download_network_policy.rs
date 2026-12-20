//! Port of `lib/domain/download_network_policy.dart`.

use std::collections::HashMap;
use std::net::IpAddr;

use regex::Regex;
use serde_json::{json, Value};

use crate::error::{AppError, AppResult, ErrorKind};
use crate::json::{as_json, Json, JsonExt};

fn policy_error() -> AppError {
    AppError::new("来源下载地址超出声明的网络权限，请更新来源后重试")
        .kind(ErrorKind::DownloadNetworkPolicy)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadNetworkPolicy {
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub ports: Vec<i64>,
}

impl DownloadNetworkPolicy {
    pub fn from_json(json: &Json) -> AppResult<Self> {
        let hosts = json.get("hosts");
        let schemes = json.get("schemes");
        let ports = json.get("ports");
        let (Some(Value::Array(host_list)), Some(Value::Array(scheme_list)), Some(Value::Array(port_list))) =
            (hosts, schemes, ports)
        else {
            return Err(policy_error());
        };
        if host_list.is_empty()
            || host_list.len() > 32
            || scheme_list.is_empty()
            || port_list.is_empty()
            || port_list.len() > 16
        {
            return Err(policy_error());
        }
        let mut hosts_out = Vec::new();
        for h in host_list {
            let Value::String(h) = h else { return Err(policy_error()) };
            if !Self::valid_host(h) {
                return Err(policy_error());
            }
            hosts_out.push(h.clone());
        }
        let mut schemes_out = Vec::new();
        for s in scheme_list {
            let Value::String(s) = s else { return Err(policy_error()) };
            if s != "http" && s != "https" {
                return Err(policy_error());
            }
            schemes_out.push(s.clone());
        }
        let mut ports_out = Vec::new();
        for p in port_list {
            let Value::Number(n) = p else { return Err(policy_error()) };
            let Some(v) = n.as_i64() else { return Err(policy_error()) };
            if !(1..=65535).contains(&v) {
                return Err(policy_error());
            }
            ports_out.push(v);
        }
        Ok(Self { hosts: hosts_out, schemes: schemes_out, ports: ports_out })
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "hosts": self.hosts,
            "schemes": self.schemes,
            "ports": self.ports,
        }))
    }

    pub fn valid_host(value: &str) -> bool {
        let host = value.strip_prefix("*.").unwrap_or(value);
        if host.len() > 253 {
            return false;
        }
        let re = Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$").unwrap();
        let blocked = Regex::new(r"\.(local|localhost|internal|invalid|test)$").unwrap();
        re.is_match(host) && !blocked.is_match(host)
    }

    pub fn host_matches(host: &str, allowed: &str) -> bool {
        if let Some(suffix) = allowed.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}"))
        } else {
            host == allowed
        }
    }

    pub fn checked_url(&self, value: &str) -> AppResult<url::Url> {
        let bad_chars = value
            .chars()
            .any(|c| c <= ' ' || c == '\u{7f}' || c == '\\');
        if value.len() > 16384 || bad_chars {
            return Err(policy_error());
        }
        let mut uri = url::Url::parse(value).map_err(|_| policy_error())?;
        if !self.schemes.iter().any(|s| s == uri.scheme()) {
            return Err(policy_error());
        }
        if !uri.username().is_empty() || uri.password().is_some() {
            return Err(policy_error());
        }
        let Some(port) = uri.port_or_known_default() else {
            return Err(policy_error());
        };
        if !self.ports.iter().any(|p| *p == port as i64) {
            return Err(policy_error());
        }
        let host = uri.host_str().unwrap_or("").to_string();
        if !self.hosts.iter().any(|h| Self::host_matches(&host, h)) {
            return Err(policy_error());
        }
        uri.set_fragment(None);
        Ok(uri)
    }

    pub fn public_address(address: &IpAddr) -> bool {
        match address {
            IpAddr::V6(addr) => {
                let b = addr.octets();
                b[0] & 0xe0 == 0x20
                    && !(b[0] == 0x20 && b[1] == 2)
                    && !(b[0] == 0x20
                        && b[1] == 1
                        && (b[2] == 0
                            || (b[2] == 0x0d && b[3] == 0xb8)
                            || b[2] == 0x10
                            || b[2] == 0x20))
            }
            IpAddr::V4(addr) => {
                let b = addr.octets();
                b[0] != 0
                    && b[0] != 10
                    && b[0] != 127
                    && b[0] < 224
                    && !(b[0] == 100 && (64..=127).contains(&b[1]))
                    && !(b[0] == 169 && b[1] == 254)
                    && !(b[0] == 172 && (16..=31).contains(&b[1]))
                    && !(b[0] == 192
                        && (b[1] == 168
                            || (b[1] == 0 && (b[2] == 0 || b[2] == 2))
                            || (b[1] == 88 && b[2] == 99)))
                    && !(b[0] == 198
                        && (b[1] == 18
                            || b[1] == 19
                            || (b[1] == 51 && b[2] == 100)))
                    && !(b[0] == 203 && b[1] == 0 && b[2] == 113)
            }
        }
    }

    pub fn redirected_headers(
        from: &url::Url,
        to: &url::Url,
        headers: &HashMap<String, String>,
    ) -> AppResult<HashMap<String, String>> {
        if from.scheme() == "https" && to.scheme() == "http" {
            return Err(policy_error());
        }
        let same_origin = from.scheme() == to.scheme()
            && from.host_str() == to.host_str()
            && from.port_or_known_default() == to.port_or_known_default();
        if same_origin {
            return Ok(headers.clone());
        }
        let allowed = [
            "accept",
            "accept-language",
            "accept-encoding",
            "user-agent",
            "range",
            "if-range",
        ];
        Ok(headers
            .iter()
            .filter(|(k, _)| allowed.contains(&k.to_lowercase().as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}
