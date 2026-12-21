/* Voice control: Web Speech API recognition + speech synthesis.
 * Works in Chromium browsers (Chrome / Edge). Recognition is unavailable in Firefox; synthesis works everywhere. */
(() => {
  const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  const NUMBERS = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, first: 1, second: 2, third: 3, fourth: 4, fifth: 5 };
  const TABS = { profile: 'profile', identity: 'profile', overview: 'profile', accounts: 'accounts', account: 'accounts', results: 'accounts', sites: 'accounts',
    graph: 'graph', map: 'graph', network: 'graph', timeline: 'timeline', history: 'timeline', infrastructure: 'infra', infra: 'infra', domain: 'infra', domains: 'infra',
    email: 'infra', dns: 'infra', intel: 'infra', analysis: 'analysis', behaviour: 'analysis', behavior: 'analysis', audit: 'analysis', history: 'history', wayback: 'history', archive: 'history', evidence: 'evidence', screenshots: 'evidence', images: 'evidence', notes: 'notes', phone: 'infra', web: 'web', crawler: 'web', crawl: 'web', search: 'web', dorks: 'web', pivots: 'pivots', pivot: 'pivots', leads: 'pivots', log: 'log', logs: 'log', console: 'log', terminal: 'log' };

  /** Turn dictated text into an identifier: "john dot doe at gmail dot com" → "john.doe@gmail.com". */
  function normaliseTarget(spoken, type) {
    let t = ` ${spoken.toLowerCase().trim()} `;
    const map = [[/\s+at\s+/g, '@'], [/\s+(dot|period|point)\s+/g, '.'], [/\s+underscore\s+/g, '_'], [/\s+(dash|hyphen|minus)\s+/g, '-'],
      [/\s+plus\s+/g, '+'], [/\s+slash\s+/g, '/'], [/\s+colon\s+/g, ':']];
    for (const [re, rep] of map) { t = t.replace(re, rep); t = t.replace(re, rep); }
    t = t.trim().replace(/\s*([@._+\-/:])\s*/g, '$1');
    // spoken digits like "john one two three" → john123
    t = t.replace(/\b(zero|one|two|three|four|five|six|seven|eight|nine)\b/g, (w) => ({ zero: 0, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9 })[w]);
    if (type === 'name') return t.replace(/\b\w/g, (c) => c.toUpperCase());
    if (type === 'phone') return t.replace(/[^\d+]/g, '').replace(/(?!^)\+/g, '');
    return t.replace(/\s+/g, '');
  }

  /** Map an utterance to {action, ...}. Returns null when nothing matches. */
  function parse(text) {
    const t = text.toLowerCase().replace(/[.,!?]+$/g, '').trim();
    let m;
    if (/^(help|what can i say|commands|show commands)/.test(t)) return { action: 'help' };
    if (/^(stop listening|voice off|turn off voice|disable voice|go to sleep)/.test(t)) return { action: 'voice-off' };
    if (/^(stop talking|be quiet|quiet|silence|shut up|stop speaking|mute)/.test(t)) return { action: 'hush' };
    if (/^(i )?(confirm|have) (authori[sz]ation|i am authori[sz]ed|permission)|^i('m| am) authori[sz]ed/.test(t)) return { action: 'authorize' };
    if (/^(stop|cancel|abort|halt)( the)?( investigation| scan)?$/.test(t)) return { action: 'cancel' };
    if ((m = t.match(/^(?:investigate|scan|search(?: for)?|look ?up|find|profile|recon|osint|check|who is|whois)\s+(?:the\s+)?(?:(user ?name|user|handle|email(?: address)?|phone(?: number)?|mobile(?: number)?|number|domain|website|site|name|person|full name|real name)\s+)?(.+)$/))) {
      const kind = m[1] || '';
      const type = /email/.test(kind) ? 'email' : /phone|mobile|number/.test(kind) ? 'phone' : /domain|website|site/.test(kind) ? 'domain' : /name|person/.test(kind) && kind !== 'username' && kind !== 'user name' ? 'name' : /user|handle/.test(kind) ? 'username' : 'auto';
      return { action: 'investigate', type, target: normaliseTarget(m[2], type) };
    }
    if ((m = t.match(/^(?:follow|investigate|open|run)?\s*pivot\s+(?:number\s+)?(\w+)$/)) || (m = t.match(/^(?:follow|investigate) (?:the )?(\w+) pivot$/))) {
      const n = NUMBERS[m[1]] || parseInt(m[1], 10);
      if (n) return { action: 'pivot', index: n - 1 };
    }
    if ((m = t.match(/^(?:show|open|go to|switch to|display|view)\s+(?:the\s+)?(\w+)(?:\s+tab)?$/)) && TABS[m[1]]) return { action: 'tab', tab: TABS[m[1]] };
    if (TABS[t]) return { action: 'tab', tab: TABS[t] };
    if (/(read|give me|play)?\s*(the )?(summary|briefing|brief)|^brief me|what did you find|tell me (about|what)/.test(t)) return { action: 'brief' };
    if (/^(status|progress|how('s| is) it going|are you done)/.test(t)) return { action: 'status' };
    if (/(open|generate|show|create|make)( the)? report/.test(t)) return { action: 'report' };
    if ((m = t.match(/export( as| to)? (json|csv)/))) return { action: 'export', format: m[2] };
    if ((m = t.match(/^(?:filter|show only|only show)\s+(found|not found|errors?|rate limited|limited|all)/))) {
      const f = { found: 'FOUND', 'not found': 'NOT FOUND', error: 'ERROR', errors: 'ERROR', 'rate limited': 'RATE LIMITED', limited: 'RATE LIMITED', all: 'ALL' }[m[1]];
      return { action: 'filter', filter: f };
    }
    if (/^(who is (it|this)|what('s| is) (their|the) name|real name)/.test(t)) return { action: 'whois' };
    if (/^(where (are|is) (they|he|she)|location)/.test(t)) return { action: 'where' };
    return null;
  }

  const Voice = {
    supported: !!Recognition,
    ttsSupported: 'speechSynthesis' in window,
    active: false,
    onCommand: () => {}, onState: () => {}, onTranscript: () => {},
    _rec: null, _restart: false, _dictate: null,

    speak(text, { interrupt = true } = {}) {
      if (!this.ttsSupported || !text) return;
      if (interrupt) speechSynthesis.cancel();
      // Chrome cuts off very long utterances; speak sentence by sentence.
      const chunks = String(text).match(/[^.!?]+[.!?]*/g) || [text];
      const voice = speechSynthesis.getVoices().find((v) => /en[-_](US|GB)/i.test(v.lang) && /Google|Natural|Aria|Jenny|Guy|Samantha|Daniel/i.test(v.name))
        || speechSynthesis.getVoices().find((v) => /^en/i.test(v.lang));
      for (const chunk of chunks) {
        const u = new SpeechSynthesisUtterance(chunk.trim());
        if (voice) u.voice = voice;
        u.rate = 1.04; u.pitch = 0.95;
        speechSynthesis.speak(u);
      }
    },
    hush() { if (this.ttsSupported) speechSynthesis.cancel(); },

    _make(continuous) {
      const rec = new Recognition();
      rec.lang = navigator.language?.startsWith('en') ? navigator.language : 'en-US';
      rec.continuous = continuous; rec.interimResults = true; rec.maxAlternatives = 3;
      return rec;
    },

    start() {
      if (!this.supported) { this.onState('unsupported'); return false; }
      if (this.active) return true;
      this.active = true; this._restart = true;
      const rec = this._rec = this._make(true);
      rec.onresult = (e) => {
        let interim = '';
        for (let i = e.resultIndex; i < e.results.length; i++) {
          const r = e.results[i];
          if (r.isFinal) {
            // try alternatives until one parses as a command
            const alts = Array.from(r).map((a) => a.transcript.trim());
            const hit = alts.map((a) => [a, parse(a)]).find(([, c]) => c);
            this.onTranscript(alts[0], true);
            this.onCommand(hit ? hit[1] : null, hit ? hit[0] : alts[0]);
          } else interim += r[0].transcript;
        }
        if (interim) this.onTranscript(interim, false);
      };
      rec.onerror = (e) => {
        if (e.error === 'not-allowed' || e.error === 'service-not-allowed') { this._restart = false; this.active = false; this.onState('denied'); }
        else if (e.error !== 'no-speech' && e.error !== 'aborted') this.onState('error', e.error);
      };
      rec.onend = () => { if (this._restart && this.active) { try { rec.start(); } catch { /* already started */ } } else this.onState('off'); };
      try { rec.start(); this.onState('listening'); } catch { /* ignore */ }
      return true;
    },

    stop() {
      this._restart = false; this.active = false;
      try { this._rec?.abort(); } catch { /* ignore */ }
      this.onState('off');
    },

    toggle() { return this.active ? (this.stop(), false) : this.start(); },

    /** One-shot dictation into the search box. */
    dictate(onText) {
      if (!this.supported) { this.onState('unsupported'); return; }
      const rec = this._make(false);
      rec.onresult = (e) => { const r = e.results[e.results.length - 1]; onText(r[0].transcript, r.isFinal); };
      rec.onend = () => this.onState(this.active ? 'listening' : 'off');
      try { rec.start(); this.onState('dictating'); } catch { /* ignore */ }
    },

    parse, normaliseTarget,
    HELP: [
      ['investigate octocat', 'start an investigation (also: scan, search for, look up)'],
      ['investigate email jane dot doe at gmail dot com', 'force a target type: email, domain, username, name'],
      ['investigate name Jane Doe', 'full-name search with username permutations'],
      ['investigate phone plus nine two three zero zero …', 'phone-number intelligence'],
      ['show web', 'search dorks, crawled pages and recursive pivots'],
      ['show analysis', 'pattern of life, stylometry, interests, self-audit'],
      ['show history', 'Wayback Machine profile history'],
      ['show evidence', 'hashed evidence + image intelligence'],
      ['show graph / timeline / accounts / pivots / log', 'switch tabs'],
      ['brief me', 'read the intelligence summary aloud'],
      ['who is it / where are they', 'quick spoken answers'],
      ['status', 'spoken progress update'],
      ['follow pivot two', 'investigate a suggested pivot'],
      ['open report / export json', 'reports & exports'],
      ['filter errors', 'filter the account sweep'],
      ['I confirm authorization', 'tick the authorisation box'],
      ['stop / stop talking / stop listening', 'cancel, mute, or turn off voice'],
    ],
  };
  if (Voice.ttsSupported) speechSynthesis.getVoices(); // warm the voice list
  window.Voice = Voice;
})();
