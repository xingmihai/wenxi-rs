//! Port of `lib/domain/xunlei_web_login.dart`.

pub struct XunleiWebLogin;

impl XunleiWebLogin {
    pub const CLIENT_ID: &'static str = "Xqp0kJBXWhwaTpB6";
    pub const STORAGE_KEY: &'static str = "credentials_Xqp0kJBXWhwaTpB6";
    pub const STORAGE_ORIGIN: &'static str = "https://pan.xunlei.com";
    pub const ACCOUNT_ORIGIN: &'static str = "https://i.xunlei.com";
    pub const ACCOUNT_CLIENT_ID: &'static str = "XW5SkOhLDjnOZP7J";

    // The cloud's embedded auth page omits Xiaomi. The account center exposes
    // all official providers and returns to the cloud to issue its own token.
    pub const LOGIN_URL: &'static str = "https://i.xunlei.com/center/account/personal/login/?redirect_url=https%3A%2F%2Fpan.xunlei.com%2F";

    pub fn read_script() -> &'static str {
        READ_SCRIPT
    }

    pub fn clear_script() -> &'static str {
        CLEAR_SCRIPT
    }
}

pub const READ_SCRIPT: &str = r####"(() => {
    try {
      const prefix = 'credentials_Xqp0kJBXWhwaTpB6';
      const sub = localStorage.getItem('current_sub');
      const raw = sub ? localStorage.getItem(prefix + '@' + sub) : localStorage.getItem(prefix);
      if (!raw) return '';
      const data = JSON.parse(raw);
      if (!data || typeof data !== 'object' || Array.isArray(data)) return '';
      if (sub && data.sub && String(data.sub) !== sub) return '';
      try {
        const captcha = JSON.parse(localStorage.getItem('captcha_Xqp0kJBXWhwaTpB6') || '{}');
        if (captcha && captcha.token && Date.parse(captcha.expires_at) > Date.now()) data.captcha_token = captcha.token;
      } catch (_) {}
      try {
        const cookie = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith('deviceid='));
        if (cookie) {
          const device = decodeURIComponent(cookie.slice(9));
          data.device_id = device.includes('.') && device.length > 32 ? device.split('.')[1].slice(0, 32) : device;
        }
      } catch (_) {}
      return JSON.stringify(data);
    } catch (_) { return ''; }
  })()"####;

pub const CLEAR_SCRIPT: &str = r####"(() => {
    const client = location.origin === 'https://i.xunlei.com' ? 'XW5SkOhLDjnOZP7J' : 'Xqp0kJBXWhwaTpB6';
    const prefix = 'credentials_' + client;
    for (const storage of [localStorage, sessionStorage]) {
      for (const key of Object.keys(storage)) {
        if (key === prefix || key.startsWith(prefix + '@') ||
            key === 'current_sub' || key === 'captcha_' + client ||
            key === 'oauth_sign_in_' + client) storage.removeItem(key);
      }
    }
  })()"####;
