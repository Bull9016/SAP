(() => {
  // ------------ State & Storage with optional AES-GCM lock --------------
  const LS_KEY = 'spaData_v2';
  const ENC_KEY = 'spaData_v2_enc'; // base64(iv):base64(cipher):base64(salt)
  const now = () => new Date().toISOString();
  let state = load();

  function defaults() {
    return {
      users: [],
      sessions: [],            // includes agenda order
      changeRequests: [],
      certificates: [],
      feedbackTemplates: [],   // {id,name,questions:[{q,type:'text'}]}
      feedback: [],            // {id,sessionId,responses:{q:answer},created_at}
      settings: {
        eventDate: '',
        enableDocs: false,
        docDeadline: '',
        briefingUrl: '',
        briefingDT: '',
        emailTemplates: {
          confirm:  { subject: "Session Confirmed: {{title}}", body: "Hi {{name}},\n\nYour session '{{title}}' is confirmed for {{timeslot}} (Track {{track}}).\nLink: {{link}}\n\nThanks!" },
          reject:   { subject: "Session Update: {{title}}",    body: "Hi {{name}},\n\nThank you for your submission '{{title}}'. Unfortunately it wasn't selected this time.\n\nBest," },
          hold:     { subject: "Session On Hold: {{title}}",   body: "Hi {{name}},\n\nYour session '{{title}}' is currently on hold. We'll update you soon.\n\nThanks!" },
          reminder: { subject: "Reminder: Action Needed for {{title}}", body: "Hi {{name}},\n\nPlease complete pending actions (confirm availability / upload documents) before the deadline.\n\nThanks!" },
          resources:{ subject: "Speaker Resources", body: "Hi {{name}},\n\nTemplates: {{link}}\nFAQ: {{link}}\n\nThanks!" }
        },
        certBgDataUrl: ''
      },
      notifications: [],
      audit: [],
      currentUserId: null
    };
  }

  function load() {
    try {
      const enc = localStorage.getItem(ENC_KEY);
      if (enc && !localStorage.getItem(LS_KEY)) return defaults(); // locked
      const raw = localStorage.getItem(LS_KEY);
      return raw ? JSON.parse(raw) : defaults();
    } catch { return defaults(); }
  }
  function save() { localStorage.setItem(LS_KEY, JSON.stringify(state)); }
  function notify(msg){ state.notifications.unshift({id:uid(state.notifications), msg, ts: now()}); save(); renderNotifications(); }
  function audit(who, action, meta){ state.audit.unshift({ts:now(), who, action, meta}); save(); renderAudit(); }

  // AES-GCM helpers
  async function lockWithPass(pass){
    const enc = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:100000, hash:'SHA-256'}, keyMaterial, {name:'AES-GCM', length:256}, true, ['encrypt','decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(localStorage.getItem(LS_KEY) || '');
    const cipher = new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM', iv}, key, data));
    localStorage.removeItem(LS_KEY);
    localStorage.setItem(ENC_KEY, b64(iv)+':'+b64(cipher)+':'+b64(salt));
  }
  async function unlockWithPass(pass){
    const enc = new TextEncoder(), dec = new TextDecoder();
    const encStr = localStorage.getItem(ENC_KEY);
    if (!encStr) throw new Error('Nothing to unlock');
    const [ivb64, ciphb64, saltb64] = encStr.split(':');
    const iv = fromb64(ivb64), cipher = fromb64(ciphb64), salt = fromb64(saltb64);
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:100000, hash:'SHA-256'}, keyMaterial, {name:'AES-GCM', length:256}, true, ['encrypt','decrypt']);
    const plain = await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, cipher);
    localStorage.setItem(LS_KEY, dec.decode(new Uint8Array(plain)));
    localStorage.removeItem(ENC_KEY);
    state = load();
  }
  const b64 = a => btoa(String.fromCharCode(...a));
  const fromb64 = s => new Uint8Array(atob(s).split('').map(c=>c.charCodeAt(0)));

  // ------------ Helpers --------------
  const $ = sel => document.querySelector(sel);
  const $$ = sel => Array.from(document.querySelectorAll(sel));
  function uid(list) { return (list.reduce((m, x)=>Math.max(m, x.id||0), 0) + 1) || 1; }
  function escapeHtml(s){ return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
  function parseMaybeJson(s){ try { return JSON.parse(s); } catch { return s; } }
  function dmy(dt){ const d = new Date(dt); return isNaN(d) ? '-' : d.toLocaleString(); }
  function daysBefore(dateStr, days){ const t = new Date(dateStr); return new Date(t.getTime() - days*86400000); }
  function isCRWindowOpen(){ const ed = state.settings.eventDate; if(!ed) return true; return new Date() < daysBefore(ed, 7); }
  function isDocWindowOpen(){ const d = state.settings.docDeadline; if(d) return new Date() < new Date(d); const ed = state.settings.eventDate; if(!ed) return true; return new Date() < daysBefore(ed, 7); }
  function currentUser(){ return state.users.find(u => u.id === state.currentUserId); }
  function findSession(id){ return state.sessions.find(x => x.id == id); }

  // ------------ Tabs --------------
  $$('.tab-btn').forEach(b => b.addEventListener('click', () => setTab(b.dataset.tab)));
  $$('.card [data-tab-jump]').forEach(b => b.addEventListener('click', () => setTab(b.dataset.tabJump)));
  function setTab(id){
    $$('.tab').forEach(el => el.classList.remove('active'));
    $('#tab-'+id).classList.add('active');
    $$('.tab-btn').forEach(btn => btn.classList.toggle('active', btn.dataset.tab === id));
  }

  // ------------ Home: Export/Import/Reset/Lock --------------
  $('#btn-export').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(state, null, 2)], {type:'application/json'});
    downloadBlob(blob, 'speaker_persona_data.json');
  });
  $('#btn-import').addEventListener('click', () => $('#import-file').click());
  $('#import-file').addEventListener('change', (e) => {
    const file = e.target.files[0]; if (!file) return;
    const reader = new FileReader();
    reader.onload = () => { try { state = JSON.parse(reader.result); save(); renderAll(); notify('Imported data.'); } catch { alert('Invalid JSON'); } };
    reader.readAsText(file);
  });
  $('#btn-reset').addEventListener('click', () => {
    if (confirm('This will clear all data. Continue?')) {
      localStorage.removeItem(LS_KEY); localStorage.removeItem(ENC_KEY);
      state = defaults(); save(); renderAll(); notify('Reset complete.');
    }
  });
  $('#btn-lock').addEventListener('click', async () => {
    const pass = $('#lock-pass').value.trim(); if(!pass) return alert('Enter passphrase');
    await lockWithPass(pass); $('#lock-hint').textContent = 'Locked. Reload page to verify.';
  });
  $('#btn-unlock').addEventListener('click', async () => {
    const pass = $('#lock-pass').value.trim(); if(!pass) return alert('Enter passphrase');
    try { await unlockWithPass(pass); renderAll(); $('#lock-hint').textContent = 'Unlocked.'; } catch { alert('Wrong passphrase'); }
  });
  function renderNotifications(){
    const box = $('#notif-list'); box.innerHTML = '';
    for (const n of state.notifications.slice(0, 24)){
      const el = document.createElement('div');
      el.className = 'small'; el.textContent = `${dmy(n.ts)} – ${n.msg}`;
      box.appendChild(el);
    }
  }

  // ------------ Speaker Register/Login --------------
  $('#speaker-register-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const email = (f.get('email')||'').trim().toLowerCase();
    if (!email) return;
    if (state.users.some(u => u.email === email)) { alert('Email already registered. Use login.'); return; }
    const u = {
      id: uid(state.users), role: 'speaker', name: f.get('name'), email,
      mobile: f.get('mobile'), track: f.get('track'), session_category: f.get('session_category'),
      tshirt_size: f.get('tshirt_size'), co_name: f.get('co_name'), co_email: f.get('co_email'),
      co_tshirt_size: f.get('co_tshirt_size'), food_choice: f.get('food_choice'),
      blood_group: f.get('blood_group'), emergency_name: f.get('emergency_name'),
      emergency_number: f.get('emergency_number'), linkedin_url: f.get('linkedin_url'),
      sap_url: f.get('sap_url'), checkin_scanned:false, tshirt_scanned:false, created_at: now()
    };
    state.users.push(u); state.currentUserId = u.id; save(); e.target.reset(); renderAll(); setTab('speaker');
    notify(`Welcome ${u.name}! Registration successful.`); audit(u.email, 'register', {});
  });

  $('#speaker-login-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const email = (new FormData(e.target).get('email')||'').trim().toLowerCase();
    const u = state.users.find(x => x.email === email);
    if (!u) { alert('No such email. Please register.'); return; }
    state.currentUserId = u.id; save(); renderAll(); setTab('speaker'); notify(`Logged in as ${u.name}.`);
  });
  $('#btn-logout').addEventListener('click', () => { state.currentUserId = null; save(); renderAll(); });

  // ------------ Speaker: Submit Session --------------
  $('#session-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const me = currentUser(); if (!me) return alert('Please login');
    const f = new FormData(e.target);
    const s = {
      id: uid(state.sessions), speakerId: me.id,
      title: f.get('title'), abstract: f.get('abstract'),
      category: f.get('category') || 'Talk', track: f.get('track') || '',
      co_email: f.get('co_email') || '',
      status: 'submitted', session_type: '', track_number: '', timeslot: '', location: '',
      is_published: false, doc_link: '', confirmed_s1: false, confirmed_s2: false,
      order: Date.now(),
      created_at: now(), last_edit_at: now()
    };
    state.sessions.unshift(s); save(); e.target.reset(); renderMySessions(); renderManager();
    notify(`Session submitted: ${s.title}`); audit(me.email, 'submit_session', {id:s.id,title:s.title});
    // Simulated email on submission
    pretendEmail(me.email, `Submission Received: ${s.title}`, `Hi ${me.name},\n\nWe received your session '${s.title}'.`);
  });

  // ------------ Change Requests --------------
  function addChangeRequest(sessionId, type, payload){
    if (!isCRWindowOpen()) { alert('Change requests disabled (1 week before event)'); return; }
    const me = currentUser(); if (!me) return;
    const cr = { id: uid(state.changeRequests), sessionId, requesterId: me.id, type, payload, status:'in_process', created_at: now() };
    state.changeRequests.unshift(cr); save(); renderManager();
    notify(`Change request from ${me.name} (#${cr.id})`); audit(me.email, 'change_request', {crid:cr.id, type});
  }

  // ------------ Agenda Render --------------
  function renderAgenda(){
    const list = state.sessions.filter(s => s.is_published);
    const box = $('#agenda-list'), empty = $('#agenda-empty');
    box.innerHTML = '';
    if (!list.length) { empty.style.display='block'; return; }
    empty.style.display='none';
    list.sort((a,b)=>{
      const o = (a.order||0) - (b.order||0);
      if (o !== 0) return o;
      return `${a.track_number} ${a.timeslot}`.localeCompare(`${b.track_number} ${b.timeslot}`);
    });
    for (const s of list){
      const sp = state.users.find(u=>u.id===s.speakerId);
      const confirmed = (s.confirmed_s1 || s.confirmed_s2);
      const el = document.createElement('div');
      el.className='session colored-border ' + (s.status==='rejected'?'color-rejected': confirmed?'color-confirmed':'color-pending');
      el.innerHTML = `
        <div class="row between">
          <div><b>${escapeHtml(s.title)}</b></div>
          <span class="badge blue">${s.session_type||s.category||'Session'}</span>
        </div>
        <div class="small muted">Track ${s.track_number||s.track||'-'} • ${s.timeslot||'-'} • ${s.location||'-'}</div>
        <div class="small">Speaker: ${escapeHtml(sp?.name||'—')}</div>
        <div class="row"><button data-fb="${s.id}" class="btn btn-pill">Give Feedback</button></div>
      `;
      box.appendChild(el);
    }
    box.querySelectorAll('button[data-fb]').forEach(btn => {
      btn.addEventListener('click', () => openFeedbackFor(Number(btn.dataset.fb)));
    });
  }

  // ------------ Feedback --------------
  function openFeedbackFor(sessionId){
    const tmpl = state.feedbackTemplates[0];
    if (!tmpl) { alert('No feedback template configured by manager.'); return; }
    const answers = {};
    for (const q of tmpl.questions){
      const val = prompt(q.q, '');
      if (val===null) return; // cancelled
      answers[q.q] = val;
    }
    state.feedback.push({ id: uid(state.feedback), sessionId, responses: answers, created_at: now() });
    save(); notify('Feedback submitted.'); audit('attendee', 'feedback', {sessionId});
  }
  $('#fb-save').addEventListener('click', () => {
    const name = $('#fb-name').value.trim() || 'Feedback';
    const lines = $('#fb-qs').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    const questions = lines.map(q => ({q, type:'text'}));
    if (!questions.length) { alert('Add at least one question.'); return; }
    state.feedbackTemplates = [{ id:1, name, questions }];
    save(); notify('Feedback template saved.');
  });
  $('#fb-export').addEventListener('click', () => {
    const header = ['Session ID','Session Title','Speaker Name','Question','Answer','Submitted At'];
    const rows = [header];
    for (const fb of state.feedback){
      const s = findSession(fb.sessionId) || {};
      const u = state.users.find(x=>x.id===s.speakerId) || {};
      for (const [q, ans] of Object.entries(fb.responses||{})){
        rows.push([fb.sessionId, s.title||'', u.name||'', q, String(ans||''), fb.created_at]);
      }
    }
    const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g,'""')}"`).join(',')).join('\n');
    downloadBlob(new Blob([csv], {type:'text/csv'}), 'feedback.csv');
  });

  // ------------ Speaker dashboard render --------------
  function renderSpeakerHeader(){
    const me = currentUser();
    $('#speaker-authed').classList.toggle('hidden', !me);
    if (me) $('#speaker-name').textContent = `${me.name} (ID ${me.id})`;

    const a = $('#briefing-link');
    const url = state.settings.briefingUrl || '#';
    a.textContent = url && url !== '#' ? url : '—';
    a.href = url;
  }

  function renderMyCertificates(){
    const me = currentUser();
    const list = state.certificates.filter(c => c.speakerId === me?.id && c.published);
    const box = $('#my-certificates'), empty = $('#my-certificates-empty');
    box.innerHTML = '';
    if (!list.length) { empty.style.display='block'; return; }
    empty.style.display='none';
    for (const c of list){
      const el = document.createElement('div');
      el.className = 'session';
      el.innerHTML = `
        <div><b>Certificate for session #${c.sessionId}</b></div>
        <div class="row">
          <a download="certificate.png" href="${c.imageDataUrl}" class="badge green">Download</a>
        </div>`;
      box.appendChild(el);
    }
  }

  function renderMySessions(){
    const me = currentUser();
    const list = state.sessions.filter(s => s.speakerId === me?.id);
    const box = $('#my-sessions'), empty = $('#my-sessions-empty');
    box.innerHTML = '';
    if (!list.length) { empty.style.display='block'; return; }
    empty.style.display='none';

    for (const s of list){
      const editClosed = !isCRWindowOpen();
      const el = document.createElement('div');
      el.className = 'session';
      el.innerHTML = `
        <div class="row between">
          <div><b>${escapeHtml(s.title)}</b></div>
          <span class="badge ${s.status==='selected'?'green':s.status==='hold'?'yellow':s.status==='rejected'?'red':'blue'}">${s.status}</span>
        </div>
        <div class="small muted">${escapeHtml(s.category)} • Track ${s.track||'-'}</div>
        <div class="row" style="margin-top:8px">
          <button data-act="confirm" data-who="s1" data-id="${s.id}" class="btn btn-pill" ${s.confirmed_s1?'disabled':''}>Confirm Me</button>
          <button data-act="confirm" data-who="s2" data-id="${s.id}" class="btn btn-pill" ${s.confirmed_s2?'disabled':''}>Confirm Co-speaker</button>
          <input placeholder="${docWindowMsg()}" ${docInputDisabled()} data-act="doc" data-id="${s.id}" />
        </div>
        <details style="margin-top:8px">
          <summary>View / Edit</summary>
          <div class="grid1">
            <input value="${escapeHtml(s.title)}" data-edit="title" data-id="${s.id}" ${editClosed?'disabled':''}>
            <textarea rows="3" data-edit="abstract" data-id="${s.id}" ${editClosed?'disabled':''}>${escapeHtml(s.abstract)}</textarea>
            <button data-act="save" data-id="${s.id}" class="btn" ${editClosed?'disabled':''}>Save Changes</button>
          </div>
        </details>
        <details style="margin-top:8px">
          <summary>Request a Change</summary>
          <div class="row">
            <select data-cr-type="${s.id}" ${editClosed?'disabled':''}>
              <option value="title">Title</option>
              <option value="abstract">Abstract</option>
              <option value="speaker_change">Speaker Change</option>
            </select>
            <input placeholder='Payload (e.g., {"newTitle":"..."})' data-cr-payload="${s.id}" ${editClosed?'disabled':''}>
            <button data-act="cr" data-id="${s.id}" class="btn" ${editClosed?'disabled':''}>Send</button>
          </div>
          ${editClosed?'<div class="small muted">Change requests disabled (1 week before event)</div>':''}
        </details>
      `;
      box.appendChild(el);
    }

    function docInputDisabled(){ return state.settings.enableDocs && isDocWindowOpen() ? '' : 'disabled'; }
    function docWindowMsg(){ return state.settings.enableDocs ? (isDocWindowOpen() ? 'Paste presentation link & press Enter' : 'Doc upload closed') : 'Doc upload not enabled'; }

    box.querySelectorAll('button[data-act="confirm"]').forEach(btn => {
      btn.addEventListener('click', () => {
        const s = findSession(btn.dataset.id);
        if (btn.dataset.who === 's1') s.confirmed_s1 = true; else s.confirmed_s2 = true;
        save(); renderMySessions(); renderAgenda();
      });
    });
    box.querySelectorAll('input[data-act="doc"]').forEach(inp => {
      inp.addEventListener('keydown', e => {
        if (e.key === 'Enter') {
          const s = findSession(inp.dataset.id);
          s.doc_link = inp.value.trim();
          save(); renderMySessions();
        }
      });
    });
    box.querySelectorAll('button[data-act="save"]').forEach(btn => {
      btn.addEventListener('click', () => {
        if (!isCRWindowOpen()) return;
        const s = findSession(btn.dataset.id);
        s.title = box.querySelector(`input[data-edit="title"][data-id="${s.id}"]`).value;
        s.abstract = box.querySelector(`textarea[data-edit="abstract"][data-id="${s.id}"]`).value;
        s.last_edit_at = now();
        save(); renderMySessions(); audit(currentUser().email, 'edit_session', {id:s.id});
      });
    });
    box.querySelectorAll('button[data-act="cr"]').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.id;
        const type = box.querySelector(`[data-cr-type="${id}"]`).value;
        const payload = box.querySelector(`[data-cr-payload="${id}"]`).value || '';
        addChangeRequest(Number(id), type, payload);
      });
    });
  }

  // ------------ Manager: Settings & Emails --------------
  $('#save-settings').addEventListener('click', () => {
    state.settings.eventDate = $('#event-date').value || '';
    state.settings.enableDocs = $('#enable-docs').checked;
    state.settings.docDeadline = $('#doc-deadline').value || '';
    state.settings.briefingUrl = $('#briefing-url').value || '';
    state.settings.briefingDT = $('#briefing-dt').value || '';
    save(); renderSpeakerHeader(); notify('Settings saved.');
  });
  $('#send-packbags').addEventListener('click', () => {
    for (const u of state.users){
      pretendEmail(u.email, 'Pack your Bags – Event Details', 'See briefing, agenda and templates in your dashboard.');
    }
    notify('“Pack your Bags” emails opened (mailto).');
  });

  const emailSelect = $('#email-template-select');
  const emailSubject = $('#email-subject');
  const emailBody = $('#email-body');
  function loadEmailForm(){
    const t = state.settings.emailTemplates[emailSelect.value];
    emailSubject.value = t?.subject || '';
    emailBody.value = t?.body || '';
  }
  emailSelect.addEventListener('change', loadEmailForm);
  $('#email-save').addEventListener('click', () => {
    state.settings.emailTemplates[emailSelect.value] = { subject: emailSubject.value, body: emailBody.value };
    save(); notify('Email template saved.');
  });
  $('#email-send-preview').addEventListener('click', () => {
    const me = currentUser() || {name:'Speaker', email:'speaker@example.com'};
    const s = state.sessions[0] || { title:'Sample Talk', timeslot:'10:00-10:45', track_number:'1' };
    const link = location.href;
    const subj = replaceTpl(emailSubject.value, me, s, link);
    const body = replaceTpl(emailBody.value, me, s, link);
    openMailto(me.email, subj, body);
  });
  function replaceTpl(str, user, session, link){
    return str.replace(/{{\s*name\s*}}/g, user.name || 'Speaker')
      .replace(/{{\s*title\s*}}/g, session.title || 'Session')
      .replace(/{{\s*timeslot\s*}}/g, session.timeslot || 'TBD')
      .replace(/{{\s*track\s*}}/g, session.track_number || session.track || 'TBD')
      .replace(/{{\s*link\s*}}/g, link || '');
  }

  // ------------ Manager: Sessions List, Reordering, Publishing --------------
  function renderManager(){
    $('#event-date').value = state.settings.eventDate || '';
    $('#enable-docs').checked = !!state.settings.enableDocs;
    $('#doc-deadline').value = state.settings.docDeadline || '';
    $('#briefing-url').value = state.settings.briefingUrl || '';
    $('#briefing-dt').value = state.settings.briefingDT || '';
    loadEmailForm();

    const box = $('#mgr-sessions'), empty = $('#mgr-sessions-empty');
    box.innerHTML = '';
    if (!state.sessions.length) { empty.style.display='block'; } else { empty.style.display='none'; }

    const list = [...state.sessions].sort((a,b) => (b.is_published - a.is_published) || ((a.order||0)-(b.order||0))).reverse();
    for (const s of list){
      const u = state.users.find(x=>x.id===s.speakerId);
      const el = document.createElement('div');
      el.className = 'session';
      el.innerHTML = `
        <div class="row between">
          <div><b>#${s.id} ${escapeHtml(s.title)}</b> <span class="small muted">by ${escapeHtml(u?.name||'Unknown')} (${escapeHtml(u?.email||'')})</span></div>
          <span class="badge ${s.status==='selected'?'green':s.status==='hold'?'yellow':s.status==='rejected'?'red':'blue'}">${s.status}</span>
        </div>
        <div class="row">
          <button data-act="status" data-id="${s.id}" data-val="selected" class="btn btn-pill">Select</button>
          <button data-act="status" data-id="${s.id}" data-val="rejected" class="btn btn-pill">Reject</button>
          <button data-act="status" data-id="${s.id}" data-val="hold" class="btn btn-pill">Hold</button>
          <button data-act="email" data-id="${s.id}" class="btn btn-pill">Send Email…</button>
        </div>
        <div class="grid3" style="margin-top:8px">
          <input placeholder="Type (Talk/Master/Demo)" value="${s.session_type}" data-bind="session_type" data-id="${s.id}">
          <input placeholder="Track #" value="${s.track_number}" data-bind="track_number" data-id="${s.id}">
          <input placeholder="Timeslot (e.g., 10:00-10:45)" value="${s.timeslot}" data-bind="timeslot" data-id="${s.id}">
          <input placeholder="Location" value="${s.location}" data-bind="location" data-id="${s.id}">
        </div>
        <div class="row" style="margin-top:8px">
          <button data-act="publish" data-id="${s.id}" class="btn">${s.is_published?'Unpublish':'Publish to Agenda'}</button>
          <button data-act="cert" data-id="${s.id}" class="btn">Publish Certificate</button>
          ${s.is_published ? `
            <button data-act="up" data-id="${s.id}" class="btn btn-pill">↑</button>
            <button data-act="down" data-id="${s.id}" class="btn btn-pill">↓</button>
          ` : ''}
        </div>
      `;
      box.appendChild(el);
    }

    box.querySelectorAll('button[data-act="status"]').forEach(b=>b.addEventListener('click', () => {
      const s = findSession(b.dataset.id);
      s.status = b.dataset.val;
      save(); renderManager(); renderAgenda();
      const u = state.users.find(x=>x.id===s.speakerId);
      const tmpl = state.settings.emailTemplates[s.status==='selected'?'confirm':s.status==='rejected'?'reject':'hold'];
      const subj = replaceTpl(tmpl.subject, u, s, location.href);
      const body = replaceTpl(tmpl.body, u, s, location.href);
      openMailto(u.email, subj, body);
    }));
    box.querySelectorAll('input[data-bind]').forEach(inp => {
      inp.addEventListener('change', () => {
        const s = findSession(inp.dataset.id);
        s[inp.dataset.bind] = inp.value; save(); renderManager(); renderAgenda();
      });
    });
    box.querySelectorAll('button[data-act="publish"]').forEach(b => b.addEventListener('click', () => {
      const s = findSession(b.dataset.id);
      s.is_published = !s.is_published;
      if (s.is_published && !s.order) s.order = Date.now();
      save(); renderManager(); renderAgenda();
    }));
    box.querySelectorAll('button[data-act="cert"]').forEach(b => b.addEventListener('click', async () => {
      const s = findSession(b.dataset.id);
      const u = state.users.find(x=>x.id===s.speakerId);
      const img = await makeCertificateImage(state.settings.certBgDataUrl, `Certificate of Appreciation`, s.title || 'Session', u?.name || `Speaker ID ${s.speakerId}`);
      state.certificates.push({ id: uid(state.certificates), sessionId: s.id, speakerId: s.speakerId, imageDataUrl: img, published: true, created_at: now() });
      save(); renderSpeakerCertificatesOf(s.speakerId);
      notify('Certificate published.');
    }));
    box.querySelectorAll('button[data-act="email"]').forEach(b => b.addEventListener('click', () => {
      const s = findSession(b.dataset.id);
      const u = state.users.find(x=>x.id===s.speakerId);
      openMailto(u.email, 'Regarding your session', `Hi ${u.name},\n\nAbout '${s.title}':\n`);
    }));
    box.querySelectorAll('button[data-act="up"]').forEach(b => b.addEventListener('click', () => bumpOrder(b.dataset.id, -1)));
    box.querySelectorAll('button[data-act="down"]').forEach(b => b.addEventListener('click', () => bumpOrder(b.dataset.id, +1)));

    // changes
    const crBox = $('#mgr-changes'), crEmpty = $('#mgr-changes-empty');
    crBox.innerHTML = '';
    if (!state.changeRequests.length) { crEmpty.style.display='block'; } else { crEmpty.style.display='none'; }
    for (const cr of state.changeRequests){
      const el = document.createElement('div');
      el.className = 'session';
      el.innerHTML = `
        <div><b>CR #${cr.id}</b> — Session ${cr.sessionId} — <span class="badge">${cr.type}</span> — <span class="small muted">${cr.status}</span></div>
        <pre class="small" style="white-space:pre-wrap">${escapeHtml(String(cr.payload || ''))}</pre>
        <div class="row">
          <button data-act="cr" data-val="accepted" data-id="${cr.id}" class="btn">Accept</button>
          <button data-act="cr" data-val="rejected" data-id="${cr.id}" class="btn">Reject</button>
        </div>
      `;
      crBox.appendChild(el);
    }
    crBox.querySelectorAll('button[data-act="cr"]').forEach(b => b.addEventListener('click', () => {
      const cr = state.changeRequests.find(x=>x.id==b.dataset.id);
      if (!cr) return; cr.status = b.dataset.val;
      if (cr.status === 'accepted') {
        try {
          const payload = parseMaybeJson(cr.payload);
          const s = findSession(cr.sessionId);
          if (s) {
            if (cr.type === 'title' && payload?.newTitle) s.title = payload.newTitle;
            if (cr.type === 'abstract' && payload?.newAbstract) s.abstract = payload.newAbstract;
            if (cr.type === 'speaker_change') { if (payload?.co_email) s.co_email = payload.co_email; }
          }
        } catch {}
      }
      save(); renderManager(); renderMySessions(); renderAgenda();
    }));
  }

  function bumpOrder(id, dir){
    const published = state.sessions.filter(s=>s.is_published).sort((a,b)=>(a.order||0)-(b.order||0));
    const idx = published.findIndex(s=>String(s.id)===String(id));
    if (idx < 0) return;
    const swapIdx = idx + dir;
    if (swapIdx < 0 || swapIdx >= published.length) return;
    const a = published[idx], b = published[swapIdx];
    const tmp = a.order; a.order = b.order; b.order = tmp;
    save(); renderManager(); renderAgenda();
  }

  // Add non-session agenda item
  $('#add-agenda-item').addEventListener('click', () => {
    const title = $('#agenda-item-title').value.trim();
    if (!title) return;
    state.sessions.push({
      id: uid(state.sessions), speakerId: 0, title, abstract: '', category: 'Agenda Item',
      track: $('#agenda-item-track').value.trim(), session_type: 'Agenda',
      track_number: $('#agenda-item-track').value.trim(),
      timeslot: $('#agenda-item-time').value.trim(), location: $('#agenda-item-location').value.trim(),
      status: 'selected', is_published: true, doc_link:'', confirmed_s1:true, confirmed_s2:false,
      order: Date.now(), created_at: now(), last_edit_at: now()
    });
    save(); renderManager(); renderAgenda();
    $('#agenda-item-title').value = ''; $('#agenda-item-track').value=''; $('#agenda-item-time').value=''; $('#agenda-item-location').value='';
  });

  // Certificate background upload
  $('#cert-bg').addEventListener('change', (e) => {
    const f = e.target.files[0]; if (!f) return;
    const reader = new FileReader();
    reader.onload = () => { state.settings.certBgDataUrl = reader.result; save(); notify('Certificate background uploaded.'); };
    reader.readAsDataURL(f);
  });

  // QR placeholder scan
  $('#qr-scan-btn').addEventListener('click', () => {
    const id = Number($('#qr-user-id').value || 0);
    const type = $('#qr-type').value;
    const u = state.users.find(x => x.id === id);
    if (!u) { $('#qr-scan-result').textContent = 'No such user id.'; return; }
    if (type === 'checkin') {
      if (u.checkin_scanned) { $('#qr-scan-result').textContent = 'Already checked in.'; return; }
      u.checkin_scanned = true; $('#qr-scan-result').textContent = 'Check-in marked.';
    } else {
      if (u.tshirt_scanned) { $('#qr-scan-result').textContent = 'T-shirt already given.'; return; }
      u.tshirt_scanned = true; $('#qr-scan-result').textContent = 'T-shirt marked as given.';
    }
    save();
  });

  // ICS for briefing
  $('#briefing-ics').addEventListener('click', () => {
    const dt = state.settings.briefingDT;
    const url = state.settings.briefingUrl || '';
    if (!dt) return alert('Manager has not set briefing date/time.');
    const ics = buildICS('Speaker Briefing', 'Online', url, new Date(dt));
    downloadBlob(new Blob([ics], {type:'text/calendar'}), 'briefing.ics');
  });

  // Exports
  $('#export-csv').addEventListener('click', () => {
    const rows = [['Session ID','Speaker Name','Speaker Email','Title','Category','Track','Status','Type','Track #','Timeslot','Location','Doc Link','Confirmed S1','Confirmed S2','Created At']];
    for (const s of state.sessions){
      const u = state.users.find(x=>x.id===s.speakerId) || {};
      rows.push([s.id, u.name||'', u.email||'', s.title, s.category, s.track, s.status, s.session_type, s.track_number, s.timeslot, s.location, s.doc_link, s.confirmed_s1, s.confirmed_s2, s.created_at]);
    }
    const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g,'""')}"`).join(',')).join('\n');
    downloadBlob(new Blob([csv], {type:'text/csv'}), 'speaker_management_sheet.csv');
  });
  $('#btn-export-agenda').addEventListener('click', () => {
    const rows = [['Title','Type','Track #','Timeslot','Location']];
    for (const s of state.sessions.filter(s=>s.is_published)){
      rows.push([s.title, s.session_type||s.category, s.track_number||s.track, s.timeslot, s.location]);
    }
    const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g,'""')}"`).join(',')).join('\n');
    downloadBlob(new Blob([csv], {type:'text/csv'}), 'agenda.csv');
  });

  // ------------ Templates (canvas generators) --------------
  $('#gen-presentation').addEventListener('click', async () => {
    const dataUrl = await makeTemplateImage('Presentation Template','Use this as a base for your slides');
    triggerDownloadDataUrl(dataUrl, 'PresentationTemplate.png');
  });
  $('#gen-promo').addEventListener('click', async () => {
    const dataUrl = await makeTemplateImage('Promo Card Template','Talk • Speaker • Time • Track');
    triggerDownloadDataUrl(dataUrl, 'PromoTemplate.png');
  });

  // ------------ Audit --------------
  function renderAudit(){
    const box = $('#audit-list'); box.innerHTML = '';
    for (const a of state.audit.slice(0, 120)){
      const el = document.createElement('div');
      el.className = 'small';
      el.textContent = `${dmy(a.ts)} — ${a.who||'system'}: ${a.action} ${JSON.stringify(a.meta||{})}`;
      box.appendChild(el);
    }
  }
  function renderSpeakerCertificatesOf(speakerId){
    const me = currentUser();
    if (me && me.id === speakerId) renderMyCertificates();
  }

  // ------------ Utilities --------------
  function makeCertificateImage(bgDataUrl, title, sessionTitle, speaker){
    return new Promise(resolve => {
      const c = document.createElement('canvas'); c.width = 1200; c.height = 800;
      const ctx = c.getContext('2d');
      function drawBase(){
        if (bgDataUrl) {
          const img = new Image();
          img.onload = () => { ctx.drawImage(img,0,0,1200,800); drawText(); };
          img.src = bgDataUrl;
        } else {
          const g = ctx.createLinearGradient(0,0,0,800);
          g.addColorStop(0,'#f8fafc'); g.addColorStop(1,'#e6eefc');
          ctx.fillStyle = g; ctx.fillRect(0,0,1200,800);
          ctx.strokeStyle = '#c7d2fe'; ctx.lineWidth = 8; ctx.strokeRect(20,20,1160,760);
          drawText();
        }
      }
      function drawText(){
        ctx.fillStyle = '#0f172a';
        ctx.font = 'bold 48px Segoe UI, Arial'; ctx.fillText(title, 80, 160);
        ctx.font = '28px Segoe UI, Arial'; ctx.fillText('Awarded to:', 80, 240);
        ctx.font = 'bold 40px Segoe UI, Arial'; ctx.fillText(speaker, 80, 290);
        ctx.font = '28px Segoe UI, Arial'; ctx.fillText('For the session:', 80, 360);
        wrapText(ctx, sessionTitle, 80, 410, 1040, 34, '28px Segoe UI, Arial');
        ctx.font = '20px Segoe UI, Arial'; ctx.fillText('Issued by Speaker Persona (Prototype)', 80, 740);
        resolve(c.toDataURL('image/png'));
      }
      drawBase();
    });
  }
  function makeTemplateImage(title, subtitle){
    return new Promise(resolve=>{
      const c = document.createElement('canvas'); c.width = 1600; c.height = 900;
      const ctx = c.getContext('2d');
      const g = ctx.createLinearGradient(0,0,0,900);
      g.addColorStop(0,'#f7faff'); g.addColorStop(1,'#e9f0ff');
      ctx.fillStyle = g; ctx.fillRect(0,0,1600,900);
      ctx.strokeStyle = '#c7d2fe'; ctx.lineWidth = 6; ctx.strokeRect(30,30,1540,840);
      ctx.fillStyle = '#0f172a';
      ctx.font = '700 64px Segoe UI, Arial'; ctx.fillText(title, 120, 200);
      ctx.font = '400 32px Segoe UI, Arial'; ctx.fillText(subtitle, 120, 260);
      ctx.font = '400 24px Segoe UI, Arial'; ctx.fillText('Event • Date • Location', 120, 320);
      resolve(c.toDataURL('image/png'));
    });
  }
  function wrapText(ctx, text, x, y, maxWidth, lineHeight, font){
    ctx.font = font;
    const words = String(text).split(/\s+/); let line = '';
    for (let n=0;n<words.length;n++){
      const test = line + words[n] + ' ';
      if (ctx.measureText(test).width > maxWidth && n > 0){
        ctx.fillText(line, x, y); line = words[n] + ' '; y += lineHeight;
      } else { line = test; }
    }
    ctx.fillText(line, x, y);
  }
  function openMailto(to, subject, body){
    const url = `mailto:${encodeURIComponent(to)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
    window.location.href = url;
  }
  function pretendEmail(to, subject, body){ openMailto(to, subject, body); }
  function buildICS(title, location, url, startDT){
    const dt = icsDate(startDT);
    const dtEnd = icsDate(new Date(startDT.getTime() + 60*60000));
    return [
      'BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Speaker Persona//EN','BEGIN:VEVENT',
      `UID:${Date.now()}@speaker-persona`,`DTSTAMP:${dt}`,`DTSTART:${dt}`,`DTEND:${dtEnd}`,
      `SUMMARY:${escapeICal(title)}`,`LOCATION:${escapeICal(location)}`,`DESCRIPTION:${escapeICal(url||'')}`,
      'END:VEVENT','END:VCALENDAR'
    ].join('\r\n');
  }
  function icsDate(d){ const p=n=>String(n).padStart(2,'0'); return `${d.getUTCFullYear()}${p(d.getUTCMonth()+1)}${p(d.getUTCDate())}T${p(d.getUTCHours())}${p(d.getUTCMinutes())}00Z`; }
  function escapeICal(s){ return String(s).replace(/([,;])/g,'\\$1'); }
  function downloadBlob(blob, filename){ const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; a.click(); }
  function triggerDownloadDataUrl(dataUrl, filename){ const a = document.createElement('a'); a.href = dataUrl; a.download = filename; a.click(); }

  // ------------ Initial render & timers --------------
  function renderAll(){
    renderNotifications();
    renderAgenda();
    renderSpeakerHeader();
    renderMySessions();
    renderMyCertificates();
    renderManager();
    renderAudit();
  }
  renderAll();

  // Reminder engine (every minute): when doc deadline within 24h, prepare reminders
  setInterval(() => {
    if (!state.settings.enableDocs || !state.settings.docDeadline) return;
    const soon = new Date(state.settings.docDeadline).getTime() - Date.now();
    if (soon < 24*3600*1000 && soon > 0){
      for (const s of state.sessions){
        const u = state.users.find(x=>x.id===s.speakerId);
        if (!u) continue;
        if (!s.confirmed_s1 || (s.co_email && !s.confirmed_s2) || !s.doc_link){
          const tmpl = state.settings.emailTemplates.reminder;
          const subj = replaceTpl(tmpl.subject, u, s, location.href);
          const body = replaceTpl(tmpl.body, u, s, location.href);
          openMailto(u.email, subj, body);
          notify(`Reminder prepared for ${u.email}`);
        }
      }
    }
  }, 60000);

})();
