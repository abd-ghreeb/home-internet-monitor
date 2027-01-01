// SPDX-License-Identifier: GPL-3.0-or-later
// Current speed and data left, in the macOS menu bar. Started by the monitor: osascript -l JavaScript menubar.js <port>
ObjC.import('Cocoa');
function run(argv) {
  const base = 'http://127.0.0.1:' + (parseInt(argv[0]) || 8377), app = $.NSApplication.sharedApplication;
  app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
  const item = $.NSStatusBar.systemStatusBar.statusItemWithLength(-1), debug = argv[1] === 'debug';
  let failed = 0, last = '', target;
  const ask = (path, body) => {
    const r = $.NSMutableURLRequest.requestWithURLCachePolicyTimeoutInterval($.NSURL.URLWithString(base + path), 1, 5);
    if (body) { r.setHTTPMethod('POST'); r.setValueForHTTPHeaderField('application/json', 'Content-Type'); r.setHTTPBody($(JSON.stringify(body)).dataUsingEncoding(4)); }
    const d = $.NSURLConnection.sendSynchronousRequestReturningResponseError(r, null, null);
    return d.isNil() ? null : JSON.parse($.NSString.alloc.initWithDataEncoding(d, 4).js);
  };
  const safe = f => { try { return f(); } catch (e) { if (debug) console.log(String(e)); return null; } };
  const draw = () => {
    const s = safe(() => ask('/api/bar'));
    if (!s || s.error) { if (++failed > 10) app.terminate(null); item.button.title = '↓ – ↑ –'; last = ''; return; }
    failed = 0; item.button.title = s.title; item.button.toolTip = s.left; if (debug) console.log(JSON.stringify(s));
    const key = JSON.stringify([s.left, s.busy, s.saver, s.boost, s.held]); if (key === last) return; last = key;
    const menu = $.NSMenu.alloc.init, add = (title, action, data, on) => {
      const i = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(title, action || null, '');
      if (action) i.target = target; if (data) i.representedObject = $(JSON.stringify(data)); if (on) i.state = 1; menu.addItem(i);
    };
    add(s.left); add(s.busy); menu.addItem($.NSMenuItem.separatorItem);
    add('Open Internet Monitor', 'open:'); add('Low-data mode', 'send:', ['/api/saver', { on: !s.saver }], s.saver);
    if (s.boost) add('End boost of ' + s.boost, 'send:', ['/api/boost/end', {}]);
    if (s.held.length) { menu.addItem($.NSMenuItem.separatorItem); s.held.forEach(h => add('Allow ' + h.name + ' now', 'send:', ['/api/allow', h])); }
    item.menu = menu;
  };
  ObjC.registerSubclass({ name: 'InternetMonitorBar', methods: {
    'tick:': { types: ['void', ['id']], implementation: () => { draw(); } },
    'open:': { types: ['void', ['id']], implementation: () => { $.NSWorkspace.sharedWorkspace.openURL($.NSURL.URLWithString(base)); } },
    'send:': { types: ['void', ['id']], implementation: i => { safe(() => { const [p, b] = JSON.parse(ObjC.unwrap(i.representedObject)); ask(p, b); }); last = ''; draw(); } } } });
  target = $.InternetMonitorBar.alloc.init;
  item.button.font = $.NSFont.monospacedDigitSystemFontOfSizeWeight(12, 0);
  draw(); $.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(2, target, 'tick:', null, true);
  app.run;
}
