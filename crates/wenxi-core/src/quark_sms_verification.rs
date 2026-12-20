//! Port of `lib/domain/quark_sms_verification.dart`.
//!
//! The official page owns its captcha SDK. This adapter only collects the
//! verification proof; SMS sending and code submission stay in the native form.

pub struct QuarkSmsVerification;

/// Mirrors `QuarkLoginService.clientId` from `lib/data/providers/quark_login.dart`.
pub const QUARK_LOGIN_CLIENT_ID: &str = "532";

/// Mirrors `QuarkCaptchaProof.fieldNames` (insertion order is preserved for
/// the capture script).
pub const QUARK_CAPTCHA_FIELD_NAMES: [&str; 14] = [
    "redirect_uri",
    "change_uid",
    "transmission_mode",
    "nc_scene",
    "nc_appkey",
    "nvc_appkey",
    "nvc_data",
    "captcha_data",
    "scene_v2",
    "sig",
    "session_id",
    "token",
    "key",
    "origin",
];

fn render_template(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut rest = template;
    while !rest.is_empty() {
        let mut earliest: Option<(usize, &str, &str)> = None;
        for (token, value) in replacements {
            if let Some(index) = rest.find(token) {
                if earliest.map(|(current, _, _)| index < current).unwrap_or(true) {
                    earliest = Some((index, token, value));
                }
            }
        }
        let Some((index, token, value)) = earliest else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..index]);
        out.push_str(value);
        rest = &rest[index + token.len()..];
    }
    out
}

impl QuarkSmsVerification {
    pub fn trusted_page(value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        let Ok(uri) = url::Url::parse(value) else {
            return false;
        };
        if uri.scheme() != "https"
            || uri.port_or_known_default() != Some(443)
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.host_str() != Some("uop.quark.cn")
            || uri.path() != "/cas/custom/login"
        {
            return false;
        }
        let pairs: Vec<(String, String)> = uri
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        let single = |name: &str| -> Option<&str> {
            let mut matches = pairs.iter().filter(|(key, _)| key == name);
            let first = matches.next()?;
            if matches.next().is_some() {
                return None;
            }
            Some(first.1.as_str())
        };
        single("custom_login_type") == Some("mobile")
            && single("client_id") == Some(QUARK_LOGIN_CLIENT_ID)
    }

    pub fn capture_script(use_slider: bool) -> String {
        let field_names = serde_json::to_string(
            &QUARK_CAPTCHA_FIELD_NAMES
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".to_string());
        render_template(
            CAPTURE_SCRIPT_TEMPLATE,
            &[
                ("__USE_SLIDER__", if use_slider { "true" } else { "false" }),
                ("__FIELD_NAMES__", field_names.as_str()),
            ],
        )
    }
}

pub const CAPTURE_SCRIPT_TEMPLATE: &str = r####"(() => {
    if (window !== window.top || location.origin !== 'https://uop.quark.cn' ||
        location.pathname !== '/cas/custom/login') return '';
    const query = new URLSearchParams(location.search);
    if (query.getAll('client_id').length !== 1 || query.getAll('custom_login_type').length !== 1 ||
        query.get('client_id') !== '532' || query.get('custom_login_type') !== 'mobile') return '';
    if (!document.body) return '';
    if (!window.__asterQuarkCaptcha) {
      window.__asterQuarkCaptcha = {instance: null, slider: false};
      const style = document.createElement('style');
      style.textContent = 'html,body{min-width:0!important;background:transparent!important}' +
        '.u_form{width:100%!important;max-width:480px!important;margin:24px auto!important;padding:16px!important;box-sizing:border-box}' +
        '.input-container>.line,#button,.u_other,#embedCont{display:none!important}' +
        '#nocaptcha{width:100%!important;min-height:48px}';
      document.head.appendChild(style);
      window.sendSmsCode = function() {};
      window.submitForm = function() {};
    }
    const sdk = window.AliyunCaptchaV2;
    const state = window.__asterQuarkCaptcha;
    if (!sdk) return '';
    if (__USE_SLIDER__ && sdk.captchaInstance && !state.slider) {
      state.slider = true;
      sdk.triggerFail({code: 'SERVER_VERIFY_FAILED'});
      return '';
    }
    if (sdk.captchaVerifyParam) {
      const fields = {};
      for (const name of __FIELD_NAMES__) {
        const input = document.querySelector('input[name="' + name + '"]');
        if (input) fields[name] = input.value;
      }
      fields.captcha_data = sdk.captchaVerifyParam;
      return JSON.stringify(fields);
    }
    if (!state.slider && sdk.captchaInstance && state.instance !== sdk.captchaInstance) {
      state.instance = sdk.captchaInstance;
      if (typeof sdk.captchaInstance.startTracelessVerification === 'function') {
        sdk.captchaInstance.startTracelessVerification();
      }
    }
    return '';
  })();"####;
