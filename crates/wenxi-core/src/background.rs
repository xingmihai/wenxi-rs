//! Port of `lib/domain/background.dart`.

use regex::Regex;
use serde_json::{json, Value};

use crate::json::{as_json, Json, JsonExt};

pub const BACKGROUND_MAX_SIDE: i64 = 2048;
pub const BACKGROUND_MAX_BYTES: i64 = 2 * 1024 * 1024;
pub const BACKGROUND_SOURCE_MAX_BYTES: i64 = 24 * 1024 * 1024;

pub fn valid_background_id(id: &str) -> bool {
    Regex::new(r"^[a-f0-9]{64}\.png$").unwrap().is_match(id)
}

fn bounded(json: &Json, key: &str, fallback: f64, min: f64, max: f64) -> f64 {
    let value = json.get(key).and_then(|v| v.as_f64()).unwrap_or(fallback);
    if value.is_finite() {
        value.clamp(min, max)
    } else {
        fallback
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BackgroundCrop {
    pub x: f64,
    pub y: f64,
    pub zoom: f64,
}

impl Default for BackgroundCrop {
    fn default() -> Self {
        Self { x: 0.5, y: 0.5, zoom: 1.0 }
    }
}

impl BackgroundCrop {
    pub fn from_json(json: &Json) -> Self {
        Self {
            x: bounded(json, "x", 0.5, 0.0, 1.0),
            y: bounded(json, "y", 0.5, 0.0, 1.0),
            zoom: bounded(json, "zoom", 1.0, 1.0, 3.0),
        }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({"x": self.x, "y": self.y, "zoom": self.zoom}))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackgroundPicture {
    pub id: String,
    pub width: i64,
    pub height: i64,
    pub phone: BackgroundCrop,
    pub desktop: BackgroundCrop,
}

impl BackgroundPicture {
    pub fn new(id: impl Into<String>, width: i64, height: i64) -> Self {
        Self {
            id: id.into(),
            width,
            height,
            phone: BackgroundCrop::default(),
            desktop: BackgroundCrop::default(),
        }
    }

    pub fn parse(value: Option<&Value>) -> Option<Self> {
        let value = value?;
        let json = as_json(value);
        let id = json.str("id");
        let width = json.integer("width");
        let height = json.integer("height");
        if !valid_background_id(&id)
            || width < 1
            || height < 1
            || width > BACKGROUND_MAX_SIDE
            || height > BACKGROUND_MAX_SIDE
        {
            return None;
        }
        Some(Self {
            id,
            width,
            height,
            phone: BackgroundCrop::from_json(&json.obj("phone")),
            desktop: BackgroundCrop::from_json(&json.obj("desktop")),
        })
    }

    pub fn crop_for(&self, wide: bool) -> BackgroundCrop {
        if wide { self.desktop } else { self.phone }
    }

    pub fn with_crop(&self, crop: BackgroundCrop, wide: bool) -> Self {
        let mut next = self.clone();
        if wide {
            next.desktop = crop;
        } else {
            next.phone = crop;
        }
        next
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "id": self.id,
            "width": self.width,
            "height": self.height,
            "phone": self.phone.to_json(),
            "desktop": self.desktop.to_json(),
        }))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackgroundSettings {
    pub day: Option<BackgroundPicture>,
    pub night: Option<BackgroundPicture>,
    pub brightness: f64,
    pub blur: f64,
    pub card_opacity: f64,
}

impl Default for BackgroundSettings {
    fn default() -> Self {
        Self {
            day: None,
            night: None,
            brightness: 0.9,
            blur: 6.0,
            card_opacity: 0.86,
        }
    }
}

impl BackgroundSettings {
    pub fn has_image(&self) -> bool {
        self.day.is_some() || self.night.is_some()
    }

    pub fn ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(day) = &self.day {
            out.push(day.id.clone());
        }
        if let Some(night) = &self.night {
            if !out.contains(&night.id) {
                out.push(night.id.clone());
            }
        }
        out
    }

    pub fn picture_for(&self, dark: bool) -> Option<&BackgroundPicture> {
        if dark {
            self.night.as_ref().or(self.day.as_ref())
        } else {
            self.day.as_ref()
        }
    }

    pub fn from_json(json: &Json) -> Self {
        Self {
            day: BackgroundPicture::parse(json.get("day")),
            night: BackgroundPicture::parse(json.get("night")),
            brightness: bounded(json, "brightness", 0.9, 0.35, 1.0),
            blur: bounded(json, "blur", 6.0, 0.0, 20.0),
            card_opacity: bounded(json, "cardOpacity", 0.86, 0.6, 1.0),
        }
    }

    pub fn with_picture(&self, image: Option<BackgroundPicture>, dark: bool) -> Self {
        let mut next = self.clone();
        if dark {
            next.night = image;
        } else {
            next.day = image;
        }
        next
    }

    pub fn copy_with(
        &self,
        brightness: Option<f64>,
        blur: Option<f64>,
        card_opacity: Option<f64>,
    ) -> Self {
        Self {
            day: self.day.clone(),
            night: self.night.clone(),
            brightness: brightness.unwrap_or(self.brightness),
            blur: blur.unwrap_or(self.blur),
            card_opacity: card_opacity.unwrap_or(self.card_opacity),
        }
    }

    pub fn without_images(&self) -> Self {
        Self {
            day: None,
            night: None,
            brightness: self.brightness,
            blur: self.blur,
            card_opacity: self.card_opacity,
        }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "day": self.day.as_ref().map(|p| p.to_json()),
            "night": self.night.as_ref().map(|p| p.to_json()),
            "brightness": self.brightness,
            "blur": self.blur,
            "cardOpacity": self.card_opacity,
        }))
    }
}
