//! Port of `lib/domain/appearance.dart`.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppPalette {
    #[default]
    Blue,
    Mint,
    Violet,
    Rose,
    Amber,
}

impl AppPalette {
    pub fn parse(value: Option<&serde_json::Value>) -> Self {
        match value.and_then(|v| v.as_str()) {
            Some("mint") => Self::Mint,
            Some("violet") => Self::Violet,
            Some("rose") => Self::Rose,
            Some("amber") => Self::Amber,
            _ => Self::Blue,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Mint => "mint",
            Self::Violet => "violet",
            Self::Rose => "rose",
            Self::Amber => "amber",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Blue => "经典蓝",
            Self::Mint => "薄荷绿",
            Self::Violet => "柔紫",
            Self::Rose => "樱花粉",
            Self::Amber => "暖橙",
        }
    }

    pub fn light_accent(self) -> u32 {
        match self {
            Self::Blue => 0xff0066d0,
            Self::Mint => 0xff087859,
            Self::Violet => 0xff7055bf,
            Self::Rose => 0xffaf3c6b,
            Self::Amber => 0xffa6510b,
        }
    }

    pub fn dark_accent(self) -> u32 {
        match self {
            Self::Blue => 0xff78b8ff,
            Self::Mint => 0xff68dcb5,
            Self::Violet => 0xffc0acff,
            Self::Rose => 0xffffadc9,
            Self::Amber => 0xffffc17d,
        }
    }

    pub fn light_companion(self) -> u32 {
        match self {
            Self::Blue => 0xff6652bb,
            Self::Mint => 0xff067c8c,
            Self::Violet => 0xff5066b9,
            Self::Rose => 0xff8653ac,
            Self::Amber => 0xffb24735,
        }
    }

    pub fn dark_companion(self) -> u32 {
        match self {
            Self::Blue => 0xffbbb0ff,
            Self::Mint => 0xff75d7e5,
            Self::Violet => 0xffafbeff,
            Self::Rose => 0xffd9b1f3,
            Self::Amber => 0xffffaf9b,
        }
    }

    pub fn colors(self, dark: bool) -> AppearanceColors {
        AppearanceColors::new(self, dark)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GlassStyle {
    #[default]
    Clear,
    Frosted,
    Solid,
}

impl GlassStyle {
    pub fn parse(value: Option<&serde_json::Value>) -> Self {
        match value.and_then(|v| v.as_str()) {
            Some("frosted") => Self::Frosted,
            Some("solid") => Self::Solid,
            _ => Self::Clear,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Frosted => "frosted",
            Self::Solid => "solid",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Clear => "液态玻璃",
            Self::Frosted => "磨砂",
            Self::Solid => "实色",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Clear => "折射页面内容，按压与滑动时呈现透镜和高光",
            Self::Frosted => "背景更柔和，文字和图标更突出",
            Self::Solid => "使用不透明背景，减少图形效果",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppearanceColors {
    pub dark: bool,
    pub accent: u32,
    pub companion: u32,
}

impl AppearanceColors {
    pub fn new(palette: AppPalette, dark: bool) -> Self {
        Self {
            dark,
            accent: if dark { palette.dark_accent() } else { palette.light_accent() },
            companion: if dark {
                palette.dark_companion()
            } else {
                palette.light_companion()
            },
        }
    }

    pub fn on_accent(&self) -> u32 {
        if self.dark { 0xff101418 } else { 0xffffffff }
    }

    pub fn foreground(&self) -> u32 {
        if self.dark { 0xfff5f5f7 } else { 0xff17191d }
    }

    pub fn muted(&self) -> u32 {
        if self.dark { 0xffb5b7bf } else { 0xff656975 }
    }

    pub fn surface(&self) -> u32 {
        self.tint(if self.dark { 0xff141416 } else { 0xffffffff }, if self.dark { 0.025 } else { 0.008 })
    }

    pub fn fill(&self) -> u32 {
        self.tint(if self.dark { 0xff262628 } else { 0xfff2f2f7 }, 0.035)
    }

    pub fn border(&self) -> u32 {
        self.tint(if self.dark { 0xff414146 } else { 0xffe2e3e8 }, 0.05)
    }

    pub fn soft_accent(&self) -> u32 {
        self.tint(self.surface(), if self.dark { 0.14 } else { 0.09 })
    }

    pub fn glass(&self) -> u32 {
        self.tint(if self.dark { 0xff1c1d21 } else { 0xffffffff }, if self.dark { 0.04 } else { 0.008 })
    }

    fn tint(&self, background: u32, amount: f64) -> u32 {
        let channel = |shift: u32| -> u32 {
            let bg = ((background >> shift) & 255) as f64;
            let ac = ((self.accent >> shift) & 255) as f64;
            ((bg * (1.0 - amount) + ac * amount).round()) as u32
        };
        0xff000000 | (channel(16) << 16) | (channel(8) << 8) | channel(0)
    }

    pub fn overlay(&self, style: GlassStyle) -> serde_json::Map<String, serde_json::Value> {
        serde_json::json!({
            "accent": self.accent,
            "onAccent": self.on_accent(),
            "companion": self.companion,
            "foreground": self.foreground(),
            "muted": self.muted(),
            "surface": self.surface(),
            "background": self.fill(),
            "border": self.border(),
            "softAccent": self.soft_accent(),
            "glassStyle": style.name(),
        })
        .as_object()
        .cloned()
        .unwrap_or_default()
    }
}
