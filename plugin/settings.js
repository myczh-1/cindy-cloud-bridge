/* 云桥 · 设置页：读写全部走电子脑 → Node worker 的 config，不在 /kv 另存一份。 */

const GHOST_ID = 'cloud-bridge';
const CHANNEL = 'cloud-bridge';
const $ = (id) => document.getElementById(id);

const channel = new BroadcastChannel(CHANNEL);
const pending = new Map();
let seq = 0;

let shares = [];

/** 目录比较：忽略 Windows 分隔符与大小写差异。 */
function sameDir(a, b) {
  const norm = (value) => {
    const text = String(value || '').replace(/\\/g, '/').replace(/\/+$/, '');
    return /^[A-Za-z]:\//.test(text) ? text.toLowerCase() : text;
  };
  return Boolean(a && b) && norm(a) === norm(b);
}

function shareSelect(choice, current, project) {
  const select = document.createElement('select');
  select.className = 'input';
  select.setAttribute('aria-label',project ? '项目共享' : '会话共享');
  const modes = {off:project?'不共享对话':'不共享',chat:'仅对话',discuss:'参与讨论',execute:'协同执行'};
  if (!project) modes.inherit = '恢复默认';
  for (const [mode,label] of Object.entries(modes)) select.add(new Option(label,mode));
  select.value = current;
  select.onchange = async () => {
    select.disabled = true;
    try {
      await ask('bridge/share',{choice:{...choice,mode:select.value}},60000);
      hint('共享设置已更新');
      await loadAll();
    } catch (error) { select.value = current; hint(error.message,true); }
    finally { select.disabled = false; }
  };
  return select;
}

channel.onmessage = (event) => {
  const data = event && event.data;
  if (!data || data.type !== 'bridge/reply') return;
  const entry = pending.get(data.reqId);
  if (!entry) return;
  clearTimeout(entry.timer);
  pending.delete(data.reqId);
  if (data.ok) entry.resolve(data.data);
  else entry.reject(new Error(data.error || 'bridge error'));
};

function ask(type, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const reqId = 's' + (seq += 1) + '-' + Date.now();
    const timer = setTimeout(() => {
      pending.delete(reqId);
      reject(new Error('电子脑没有响应，请重开插件页'));
    }, timeoutMs || 25000);
    pending.set(reqId, { resolve, reject, timer });
    channel.postMessage(Object.assign({ type, reqId }, payload || {}));
  });
}

async function wake() {
  try { await fetch('cindy-ghost://' + GHOST_ID + '/wake'); } catch { /* ignore */ }
}

function hint(text, bad) {
  const el = $('hint');
  el.textContent = text || '';
  el.style.color = bad ? '#d1242f' : '';
  if (text) setTimeout(() => { if (el.textContent === text) el.textContent = ''; }, 3000);
}

function renderSessions(payload) {
  const list = $('sessionList');
  list.innerHTML = '';
  const sessions = (payload && payload.sessions) || [];
  if (!sessions.length) {
    const empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = '没有可列出的会话';
    list.appendChild(empty);
    return;
  }
  for (const session of sessions) {
    const row = document.createElement('div');
    row.className = 'session';

    const title = document.createElement('div');
    title.className = 'session-title';
    title.textContent = session.title || session.session_id;
    const meta = document.createElement('div');
    meta.className = 'session-meta';
    meta.textContent = (session.model || '') + ' · ' + (session.status || '') + ' · ' + (session.session_id || '').slice(0, 8);

    const actions = document.createElement('div');
    actions.className = 'session-actions';

    if (session.origin === 'project') meta.textContent += ' · 跟随项目';
    if (session.until) meta.textContent += ' · 至 ' + new Date(session.until).toLocaleString();
    if (session.writable && !session.readable) meta.textContent += ' · 已允许追加指令';
    const permission = shareSelect({sessionId:session.session_id},session.mode,false);
    if (session.writable && !session.readable) {
      permission.add(new Option('仅允许指令','legacy'));
      permission.value = 'legacy';
      permission.options[permission.selectedIndex].disabled = true;
    }
    actions.append(permission);
    const left = document.createElement('div');
    left.append(title, meta);
    row.append(left, actions);
    list.appendChild(row);
  }
}

function renderRoots(roots) {
  const list = $('rootList');
  list.innerHTML = '';
  if (!roots.length) {
    const empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = '还没有授权任何目录';
    list.appendChild(empty);
    return;
  }
  for (const root of roots) {
    const row = document.createElement('div');
    row.className = 'session';
    const left = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'session-title mono';
    title.textContent = root;
    left.appendChild(title);
    const actions = document.createElement('div');
    actions.className = 'session-actions';
    const button = document.createElement('button');
    button.className = 'btn ghost small';
    button.textContent = '撤销';
    button.onclick = async () => {
      await ask('bridge/roots/revoke', { path: root }, 20000).catch(() => {});
      await loadAll().catch(() => {});
    };
    actions.appendChild(button);
    row.append(left, actions);
    list.appendChild(row);
  }
}

function renderPending(items) {
  const list = $('pendingList');
  list.innerHTML = '';
  if (!items.length) {
    const empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = '没有待批准的请求';
    list.appendChild(empty);
    return;
  }
  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'session';
    const left = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'session-title mono';
    title.textContent = item.path;
    const meta = document.createElement('div');
    meta.className = 'session-meta';
    meta.textContent = (item.tool || '') + ' · ' + (item.at || '');
    left.append(title, meta);

    const actions = document.createElement('div');
    actions.className = 'session-actions';
    const allow = document.createElement('button');
    allow.className = 'btn small';
    allow.textContent = '允许';
    allow.onclick = async () => {
      await ask('bridge/roots/approve', { id: item.id }, 20000).catch(() => {});
      await loadAll().catch(() => {});
    };
    const deny = document.createElement('button');
    deny.className = 'btn ghost small';
    deny.textContent = '忽略';
    deny.onclick = async () => {
      await ask('bridge/roots/dismiss', { id: item.id }, 20000).catch(() => {});
      await loadAll().catch(() => {});
    };
    actions.append(allow, deny);
    row.append(left, actions);
    list.appendChild(row);
  }
}

function renderProjects(projects) {
  const list = $('projectList');
  list.innerHTML = '';
  if (!projects.length) {
    const empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = 'Cindy 里还没有登记项目';
    list.appendChild(empty);
    return;
  }
  for (const project of projects) {
    const row = document.createElement('div');
    row.className = 'session';
    const left = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'session-title';
    title.textContent = project.name || project.path;
    const meta = document.createElement('div');
    meta.className = 'session-meta';
    meta.textContent = project.path;
    left.append(title, meta);

    const actions = document.createElement('div');
    actions.className = 'session-actions';
    const button = document.createElement('button');
    button.className = 'btn small';
    button.textContent = project.allowed ? '文件已授权' : '加入文件白名单';
    button.disabled = Boolean(project.allowed);
    button.onclick = async () => {
      await ask('bridge/projects/allow', { path: project.path }, 20000).catch(() => {});
      await loadAll().catch(() => {});
    };
    const existing = shares.find(s=>!s.id && sameDir(s.dir, project.path));
    const choice = {scope:'project',dir:project.path,future:!!existing?.future};
    const select = shareSelect(choice,existing?.mode||'off',true);
    const label = document.createElement('label');
    const future = document.createElement('input');
    future.type='checkbox';
    future.checked=choice.future;
    future.onchange=()=>{
      choice.future=future.checked;
      if (select.value !== 'off') select.onchange();
    };
    label.append(future,'含新对话');
    actions.append(select,label);
    actions.appendChild(button);
    row.append(left, actions);
    list.appendChild(row);
  }
}

function showTunnelFields() {
  const mode = $('tunnelMode').value;
  $('domainRow').hidden = mode === 'quick';
  $('tokenRow').hidden = $('cloudLink').hidden = mode !== 'named';
  $('modeHint').textContent = {
    quick:'重新连接后地址会变，需更新客户端。',
    named:'将 Cloudflare 的服务地址设为 http://127.0.0.1:8788。',
    external:'请自行维护 HTTPS 转发，云桥仅验证地址。'
  }[mode];
}
$('tunnelMode').onchange = showTunnelFields;

async function loadAll() {
  await wake();
  const data = await ask('bridge/status', {}, 20000);
  renderClients(data.status);
  const config = data.status.config || {};
  $('enableWrite').checked = Boolean(config.enableWrite);

  const route = config.modelRoute || {};
  $('permissionMode').value = config.taskPermissionMode || 'ask';
  $('modelAgent').value = route.agentKind || '';
  $('modelProvider').value = route.providerId || '';
  $('modelName').value = route.model || '';
  $('modelEffort').value = route.effort || '';

  const tunnelCfg = config.tunnel || {};
  $('tunnelMode').value = tunnelCfg.mode || 'quick';
  const t = data.status.tunnel || {};
  $('connection').textContent = t.verified ? '已连接' : ({retrying:'自动重连中',starting:'连接中',error:'连接失败',running:'尚未验证'})[t.status] || '未启动';
  showTunnelFields();
  $('hostname').value = tunnelCfg.hostname || '';
  $('tunnelToken').value = '';
  $('tunnelToken').placeholder = (tunnelCfg.tokenConfigured || tunnelCfg.credentialsFile) ? '已保存（填写新值可替换）' : '粘贴 Cloudflare Tunnel Token';

  shares = config.shares || [];
  renderRoots(config.allowedRoots || []);

  const sessions = await ask('bridge/sessions', { limit: 30 }, 45000);
  renderSessions(sessions);

  const pending = await ask('bridge/roots', {}, 20000);
  renderPending(pending.pending || []);

  try {
    const projects = await ask('bridge/projects', {}, 30000);
    const rows = projects.projects || [];
    for (const grant of shares.filter(s=>!s.id)) {
      if (!rows.some(p=>sameDir(p.path, grant.dir))) rows.unshift({path:grant.dir});
    }
    renderProjects(rows);
  } catch {
    renderProjects([]);
  }
}

$('reload').onclick = () => loadAll().catch((error) => hint(error.message, true));

$('reloadSessions').onclick = async () => {
  try {
    renderSessions(await ask('bridge/sessions', { limit: 30 }, 45000));
  } catch (error) {
    hint(error.message, true);
  }
};

$('reloadPending').onclick = async () => {
  try {
    const pending = await ask('bridge/roots', {}, 20000);
    renderPending(pending.pending || []);
  } catch (error) { hint(error.message, true); }
};

$('reloadProjects').onclick = async () => {
  try {
    const projects = await ask('bridge/projects', {}, 30000);
    const rows = projects.projects || [];
    for (const grant of shares.filter(s=>!s.id)) {
      if (!rows.some(p=>sameDir(p.path, grant.dir))) rows.unshift({path:grant.dir});
    }
    renderProjects(rows);
  } catch (error) { hint(error.message, true); }
};

$('addRoot').onclick = async () => {
  const value = $('manualRoot').value.trim();
  if (!value) return;
  try {
    await ask('bridge/projects/allow', { path: value }, 20000);
    $('manualRoot').value = '';
    await loadAll();
    hint('已加入白名单');
  } catch (error) { hint(error.message, true); }
};

$('applyTunnel').onclick = async () => {
  const mode = $('tunnelMode').value;
  const token = $('tunnelToken').value.trim();
  $('applyTunnel').disabled = true;
  $('tunnelHint').textContent = '正在连接…';
  try {
    const hostname = $('hostname').value.trim().replace(/^https?:\/\//i,'').replace(/\/$/,'');
    if (mode !== 'quick' && !/^[a-z0-9.-]+$/i.test(hostname)) throw new Error('请填写公网域名，不含路径。');
    if (token && mode === 'named') {
      const put = await fetch('/secrets/tunnel_token', { method: 'PUT', body: JSON.stringify({ value: token }) });
      if (!put.ok) throw new Error('token 保存失败（' + put.status + '）');
    }
    await ask('bridge/tunnel/configure', {
      mode,
      hostname: mode === 'quick' ? '' : hostname,
      publicUrl: mode === 'quick' ? '' : 'https://' + hostname,
      autoStart: mode !== 'quick',
      replaceCredentials: mode === 'named' && Boolean(token),
    }, 25000);
    const result = await ask('bridge/tunnel', { action: 'start', mode }, 95000);
    $('connection').textContent = result.ok ? '已连接' : result.tunnel?.status === 'retrying' ? '自动重连中' : '未连接';
    $('tunnelHint').textContent = result.ok ? result.publicUrl : result.error || '连接失败';
    if (token && mode === 'named') $('tunnelToken').placeholder = '已保存（填写新值可替换）';
    $('tunnelToken').value = '';
  } catch (error) {
    $('tunnelHint').textContent = error.message;
  } finally {
    $('applyTunnel').disabled = false;
  }
};

$('save').onclick = async () => {
  const patch = {
    enableWrite: $('enableWrite').checked,
    taskPermissionMode: $('permissionMode').value,
    modelRoute: !$('modelProvider').value.trim() && !$('modelName').value.trim() ? null : {
      agentKind: $('modelAgent').value.trim() || 'pi',
      providerId: $('modelProvider').value.trim(),
      model: $('modelName').value.trim(),
      effort: $('modelEffort').value.trim(),
      fastMode: false,
    },
  };
  try {
    await ask('bridge/config', { patch }, 25000);
    hint('已保存');
  } catch (error) {
    hint(error.message, true);
  }
};

loadAll().catch((error) => hint(error.message, true));
