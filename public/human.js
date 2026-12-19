// Turnstile loader. Exposes window.human.token() -> Promise<token|null>.
// Returns null (and everything still works) when Turnstile is disabled, i.e. no site key configured.
window.human = (function () {
  let siteKey = null, ready = null, widgetId = null, pending = null;
  function init() {
    if (ready) return ready;
    ready = (async () => {
      const cfg = await fetch('/api/public-config').then((r) => r.json()).catch(() => ({}));
      siteKey = cfg.turnstile || '';
      if (!siteKey) return;
      await new Promise((res, rej) => {
        const s = document.createElement('script');
        s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        s.async = true; s.onload = res; s.onerror = rej;
        document.head.appendChild(s);
      });
      const holder = document.createElement('div');
      holder.className = 'cf-holder';
      document.body.appendChild(holder);
      widgetId = window.turnstile.render(holder, {
        sitekey: siteKey, size: 'invisible',
        callback: (t) => { pending?.resolve(t); pending = null; },
        'error-callback': () => { pending?.resolve(null); pending = null; },
        'timeout-callback': () => { pending?.resolve(null); pending = null; },
      });
    })();
    return ready;
  }
  async function token() {
    await init();
    if (!siteKey) return null;
    return new Promise((resolve) => {
      pending = { resolve };
      try { window.turnstile.reset(widgetId); window.turnstile.execute(widgetId); } catch { resolve(null); }
    });
  }
  return { token };
})();
