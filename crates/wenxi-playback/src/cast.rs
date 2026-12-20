//! DLNA/UPnP casting (port of `lib/playback/cast/*`).
//!
//! Discovers MediaRenderer devices via SSDP and controls them with the
//! AVTransport / RenderingControl SOAP actions.

use std::net::SocketAddr;
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlnaRenderer {
    pub name: String,
    pub location: String,
    pub control_url: String,
    pub volume_url: Option<String>,
    pub udn: String,
}

impl DlnaRenderer {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "location": self.location,
            "controlUrl": self.control_url,
            "volumeUrl": self.volume_url,
            "udn": self.udn,
        })
    }
}

/// Discover DLNA MediaRenderers with an SSDP M-SEARCH multicast.
pub async fn discover_dlna(timeout: Duration) -> Vec<DlnaRenderer> {
    let socket = match tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await {
        Ok(socket) => socket,
        Err(_) => return Vec::new(),
    };
    let _ = socket.set_broadcast(true);
    let search = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 3\r\n",
        "ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n",
        "\r\n"
    );
    let _ = socket
        .send_to(search.as_bytes(), ("239.255.255.250", 1900))
        .await;
    let mut locations: Vec<String> = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _addr))) => {
                let text = String::from_utf8_lossy(&buf[..len]);
                if let Some(location) = header_value(&text, "location") {
                    if !locations.contains(&location) {
                        locations.push(location);
                    }
                }
            }
            _ => break,
        }
    }
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let mut renderers = Vec::new();
    for location in locations {
        if let Ok(Some(renderer)) = fetch_description(&client, &location).await {
            if !renderers.iter().any(|r: &DlnaRenderer| r.udn == renderer.udn && !renderer.udn.is_empty()) {
                renderers.push(renderer);
            }
        }
    }
    renderers
}

fn header_value(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case(name) {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let re = Regex::new(&format!(r"(?is)<{tag}>(.*?)</{tag}>")).ok()?;
    re.captures(xml).map(|c| c[1].trim().to_string())
}

async fn fetch_description(
    client: &reqwest::Client,
    location: &str,
) -> AppResult<Option<DlnaRenderer>> {
    let response = client
        .get(location)
        .send()
        .await
        .map_err(|e| AppError::new(e.to_string()))?;
    let text = response.text().await.map_err(|e| AppError::new(e.to_string()))?;
    let name = tag_value(&text, "friendlyName").unwrap_or_else(|| "DLNA 设备".into());
    let udn = tag_value(&text, "UDN").unwrap_or_default();
    // Find the AVTransport service control URL.
    let url_base = url::Url::parse(location).map_err(|e| AppError::new(e.to_string()))?;
    let service_re = Regex::new(
        r"(?is)<service>.*?<serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>.*?<controlURL>(.*?)</controlURL>.*?</service>",
    )
    .unwrap();
    let control = service_re
        .captures(&text)
        .map(|c| c[1].trim().to_string());
    let Some(control) = control else {
        return Ok(None);
    };
    let control_url = url_base
        .join(&control)
        .map(|u| u.to_string())
        .unwrap_or(control);
    let volume_re = Regex::new(
        r"(?is)<service>.*?<serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>.*?<controlURL>(.*?)</controlURL>.*?</service>",
    )
    .unwrap();
    let volume_url = volume_re
        .captures(&text)
        .and_then(|c| url_base.join(c[1].trim()).ok())
        .map(|u| u.to_string());
    Ok(Some(DlnaRenderer {
        name,
        location: location.to_string(),
        control_url,
        volume_url,
        udn,
    }))
}

fn soap_envelope(action: &str, service: &str, args: &[(&str, String)]) -> String {
    let body: String = args
        .iter()
        .map(|(k, v)| format!("<{k}>{}</{k}>", xml_escape(v)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" soap:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<soap:Body><u:{action} xmlns:u=\"urn:schemas-upnp-org:service:{service}:1\">{body}</u:{action}></soap:Body>\
</soap:Envelope>"
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn av_transport(
    client: &reqwest::Client,
    renderer: &DlnaRenderer,
    action: &str,
    args: &[(&str, String)],
) -> AppResult<String> {
    let envelope = soap_envelope(action, "AVTransport", args);
    let response = client
        .post(&renderer.control_url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header(
            "SOAPACTION",
            format!("\"urn:schemas-upnp-org:service:AVTransport:1#{action}\""),
        )
        .body(envelope)
        .send()
        .await
        .map_err(|e| AppError::new(format!("电视连接失败：{e}")))?;
    let status = response.status().as_u16();
    let text = response.text().await.map_err(|e| AppError::new(e.to_string()))?;
    if !(200..300).contains(&status) {
        return Err(AppError::new(format!("电视返回错误（HTTP {status}）")));
    }
    Ok(text)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Set the media URL and start playback on a renderer.
pub async fn cast_media(
    renderer: &DlnaRenderer,
    url: &str,
    title: &str,
    mime: &str,
) -> AppResult<()> {
    require(!url.is_empty(), "投屏地址无效")?;
    let metadata = format!(
        "<DIDL-Lite xmlns=\"urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:upnp=\"urn:schemas-upnp-org:metadata-1-0/upnp/\"><item id=\"0\" parentID=\"-1\" restricted=\"1\"><dc:title>{}</dc:title><upnp:class>object.item.videoItem</upnp:class><res protocolInfo=\"http-get:*:{}:*\">{}</res></item></DIDL-Lite>",
        xml_escape(title),
        xml_escape(mime),
        xml_escape(url)
    );
    let c = client();
    av_transport(
        &c,
        renderer,
        "SetAVTransportURI",
        &[
            ("InstanceID", "0".into()),
            ("CurrentURI", url.to_string()),
            ("CurrentURIMetaData", metadata),
        ],
    )
    .await?;
    av_transport(
        &c,
        renderer,
        "Play",
        &[("InstanceID", "0".into()), ("Speed", "1".into())],
    )
    .await?;
    Ok(())
}

pub async fn cast_pause(renderer: &DlnaRenderer) -> AppResult<()> {
    let c = client();
    av_transport(
        &c,
        renderer,
        "Pause",
        &[("InstanceID", "0".into())],
    )
    .await?;
    Ok(())
}

pub async fn cast_play(renderer: &DlnaRenderer) -> AppResult<()> {
    let c = client();
    av_transport(
        &c,
        renderer,
        "Play",
        &[("InstanceID", "0".into()), ("Speed", "1".into())],
    )
    .await?;
    Ok(())
}

pub async fn cast_stop(renderer: &DlnaRenderer) -> AppResult<()> {
    let c = client();
    av_transport(&c, renderer, "Stop", &[("InstanceID", "0".into())]).await?;
    Ok(())
}

pub async fn cast_seek(renderer: &DlnaRenderer, position_ms: i64) -> AppResult<()> {
    let seconds = position_ms.max(0) / 1000;
    let target = format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    );
    let c = client();
    av_transport(
        &c,
        renderer,
        "Seek",
        &[
            ("InstanceID", "0".into()),
            ("Unit", "REL_TIME".into()),
            ("Target", target),
        ],
    )
    .await?;
    Ok(())
}

/// Query transport state and position from a renderer.
pub async fn cast_status(renderer: &DlnaRenderer) -> AppResult<Value> {
    let c = client();
    let transport = av_transport(
        &c,
        renderer,
        "GetTransportInfo",
        &[("InstanceID", "0".into())],
    )
    .await?;
    let position = av_transport(
        &c,
        renderer,
        "GetPositionInfo",
        &[("InstanceID", "0".into())],
    )
    .await?;
    Ok(json!({
        "state": tag_value(&transport, "CurrentTransportState").unwrap_or_default(),
        "position": tag_value(&position, "RelTime").unwrap_or_default(),
        "duration": tag_value(&position, "TrackDuration").unwrap_or_default(),
    }))
}

/// Set the renderer volume (0..=100).
pub async fn cast_volume(renderer: &DlnaRenderer, volume: i64) -> AppResult<()> {
    let Some(volume_url) = &renderer.volume_url else {
        return Err(AppError::new("设备不支持音量调节"));
    };
    let envelope = soap_envelope(
        "SetVolume",
        "RenderingControl",
        &[
            ("InstanceID", "0".into()),
            ("Channel", "Master".into()),
            ("DesiredVolume", volume.clamp(0, 100).to_string()),
        ],
    );
    let response = client()
        .post(volume_url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header(
            "SOAPACTION",
            "\"urn:schemas-upnp-org:service:RenderingControl:1#SetVolume\"",
        )
        .body(envelope)
        .send()
        .await
        .map_err(|e| AppError::new(format!("电视连接失败：{e}")))?;
    if !(200..300).contains(&response.status().as_u16()) {
        return Err(AppError::new("电视拒绝了音量调节"));
    }
    Ok(())
}

/// Parse a raw SSDP response (useful for tests).
pub fn parse_ssdp_location(response: &str) -> Option<String> {
    header_value(response, "location")
}

#[allow(dead_code)]
fn _addr_marker(_: SocketAddr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssdp_location() {
        let response = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.2:1900/desc.xml\r\nST: upnp:rootdevice\r\n";
        assert_eq!(
            parse_ssdp_location(response).as_deref(),
            Some("http://192.168.1.2:1900/desc.xml")
        );
    }

    #[test]
    fn builds_soap_envelope() {
        let envelope = soap_envelope("Play", "AVTransport", &[("Speed", "1".into())]);
        assert!(envelope.contains("u:Play"));
        assert!(envelope.contains("<Speed>1</Speed>"));
    }
}
