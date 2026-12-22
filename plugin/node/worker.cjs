'use strict';
/**
 * cloud-bridge — 随包 Node 工作进程
 *
 * 结构：
 *   config     本地配置（端口 / 白名单目录 / 写入开关 / token）
 *   guard      路径白名单校验（realpath + 前缀）
 *   tools      MCP 工具实现（git / 文件 / 隧道）
 *   mcp        Streamable HTTP 传输与 JSON-RPC 分发
 *   tunnel     cloudflared 子进程管理（named / quick）
 *
 * 红线：stdout 只写 JSON-RPC 行；日志一律走 stderr。
 */

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const readline = require('node:readline');

const PLUGIN_ID = 'cloud-bridge';
const VERSION = '1.3.1';
const HOST = '127.0.0.1';
const PROTOCOL_VERSION = '2025-06-18';
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const LEGACY_DIR = path.join(os.tmpdir(), PLUGIN_ID);
const STATE_DIR = path.join(os.homedir(), '.cloud-bridge');
const CONFIG_FILE = path.join(STATE_DIR, 'config.json');
const AUTH_FILE = path.join(STATE_DIR, 'clients-v3.json');
const MAX_READ_BYTES = 256 * 1024;
const MAX_READ_LINES = 2000;
const MAX_STDOUT_LINE = 900 * 1024; // 单行 stdout 上限 1MB，留余量

/** 隧道相关全部来自用户配置，不再内置任何个人域名或凭据。 */
const TUNNEL_HELP = '尚未配置公网通道：在插件设置里选择 quick 模式（零配置），或填 Cloudflare Tunnel Token + 自己的域名。';

function resolvedTunnel(opts) {
  const cfg = (state.config.tunnel || {});
  return {
    mode: (opts && opts.mode) || cfg.mode || 'quick',
    hostname: (opts && opts.hostname) || cfg.hostname || '',
    publicUrl: (opts && opts.publicUrl) || cfg.publicUrl || '',
    tunnelId: (opts && opts.tunnelId) || cfg.tunnelId || '',
    credentialsFile: (opts && opts.credentialsFile) || cfg.credentialsFile || '',
  };
}

const DEFAULT_CONFIG = {
  port: 8788,
  allowedRoots: [],
  enableWrite: false,
  maxDiffChars: 60000,
  sessionWhitelist: [],
  shares: [], cloudTasks: [],
  writableSessions: [],
  taskPermissionMode: 'ask',
  modelRoute: null,
  tunnel: { mode: 'quick', autoStart: false, hostname: '', publicUrl: '', tokenConfigured: false },
};

function log(...parts) {
  process.stderr.write('[cloud-bridge] ' + parts.join(' ') + '\n');
}

/* ---------------------------------------------------------------- config */

// 只在第一次启动时搬迁 1.2 的配置与双客户端配对，绝不导入旧静态密钥。
function initStateDir() {
  const owned = st => !process.getuid || (st.uid === process.getuid() && !(st.mode & 0o022));
  if (fs.existsSync(STATE_DIR)) {
    const st = fs.lstatSync(STATE_DIR);
    if (!st.isDirectory() || !owned(st)) throw new Error('云桥数据目录不安全');
    if (process.getuid) fs.chmodSync(STATE_DIR, 0o700);
    return;
  }
  const staging = fs.mkdtempSync(STATE_DIR + '-');
  try {
    if (fs.existsSync(LEGACY_DIR)) {
      const dir = fs.lstatSync(LEGACY_DIR);
      if (dir.isDirectory() && owned(dir)) {
        for (const file of ['config.json', 'clients-v3.json']) {
          const src = path.join(LEGACY_DIR, file);
          if (!fs.existsSync(src)) continue;
          const st = fs.lstatSync(src);
          if (!st.isFile() || !owned(st) || st.nlink !== 1) throw new Error('旧配置文件不安全');
          const data = fs.readFileSync(src, 'utf8');
          JSON.parse(data);
          fs.writeFileSync(path.join(staging, file), data, {mode:0o600});
        }
      }
    }
    fs.renameSync(staging, STATE_DIR);
  } catch (error) {
    fs.rmSync(staging, {recursive:true, force:true});
    throw error;
  }
}

initStateDir();

function loadConfig() {
  const stored = fs.existsSync(CONFIG_FILE) ? JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')) : {};
  const merged = Object.assign({}, DEFAULT_CONFIG, stored);
  merged.tunnel = Object.assign({}, DEFAULT_CONFIG.tunnel, stored.tunnel || {});
  merged.allowedRoots = Array.isArray(merged.allowedRoots) ? merged.allowedRoots.filter(Boolean) : [];
  merged.sessionWhitelist = Array.isArray(merged.sessionWhitelist) ? merged.sessionWhitelist.filter(Boolean) : [];
  merged.writableSessions = Array.isArray(merged.writableSessions) ? merged.writableSessions.filter(Boolean) : [];
  return merged;
}

function saveConfig(patch) {
  const next = Object.assign({}, state.config, patch || {});
  if (patch && patch.tunnel) next.tunnel = Object.assign({}, state.config.tunnel, patch.tunnel);
  try {
    const tmp = CONFIG_FILE + '.' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify(next, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp,CONFIG_FILE);
  } catch (error) {
    throw new Error('config write failed: ' + String((error && error.message) || error));
  }
  state.config = next;
  return next;
}

const state = {
  startedAt: Date.now(),
  config: loadConfig(),
  listening: false,
  listenError: null,
  requests: 0,
  authFailures: 0,
  lastRequestAt: null,
  audit: [],
  reqLog: [],
  rpcLog: [],

  pendingRoots: [],
  tunnelToken: '',
  oauthLog: [],
  currentTool: null,
  tunnel: idleTunnel(),
};

function idleTunnel() {
  return {mode:'off', status:'stopped', publicUrl:null, verified:false, pid:null,
    startedAt:null, lastError:null, stderrTail:[], retryAt:null, retryCount:0};
}

const PORT = Number(process.env.CLOUD_BRIDGE_PORT || process.env.CINDY_MCP_BRIDGE_PORT || state.config.port || 8788);

/* ------------------------------------------------- 目录授权（会话 / 项目） */

function registerPendingRoot(target) {
  const existing = state.pendingRoots.find((item) => item.path === target);
  if (existing) return existing.id;
  const id = 'p' + crypto.randomBytes(4).toString('hex');
  state.pendingRoots.push({ id, path: target, tool: state.currentTool, at: new Date().toISOString() });
  if (state.pendingRoots.length > 20) state.pendingRoots.shift();
  return id;
}

/* ----------------------------------------------------------------- guard */

class ToolError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function fail(code, message) {
  throw new ToolError(code, message);
}

function realpathOrSelf(target) {
  try {
    return fs.realpathSync(target);
  } catch {
    return path.resolve(target);
  }
}

function isInside(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function pathKey(target) {
  if (!target || typeof target !== 'string') return '';
  const resolved = realpathOrSelf(target);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/** 比较两个目录是否指向同一位置：忽略分隔符与 Windows 盘符/目录大小写差异。 */
function samePath(a, b) {
  const left = pathKey(a), right = pathKey(b);
  return left !== '' && left === right;
}

/** 只接受本机真实目录：排除远程会话、符号链接指向别处与不存在的路径。 */
function isRealLocalDir(target) {
  if (!target || typeof target !== 'string' || !path.isAbsolute(target)) return false;
  try {
    const resolved = path.resolve(target);
    const real = fs.realpathSync(resolved);
    const normalize = (value) => process.platform === 'win32' ? value.toLowerCase() : value;
    if (normalize(resolved) !== normalize(real)) return false;
    return fs.statSync(real).isDirectory();
  } catch {
    return false;
  }
}

/** workdir 必须是 allowedRoots 中某项的真实子路径。 */
function resolveWorkdir(rawWorkdir) {
  if (!state.config.allowedRoots.length && !readRoots().length) {
    fail('E_NO_ROOTS', '尚未配置工作目录白名单：请先在插件设置里选择允许访问的目录。');
  }
  if (!rawWorkdir || typeof rawWorkdir !== 'string') {
    fail('E_INVALID_ARGS', 'workdir 必填，必须是白名单内的绝对路径。');
  }
  if (!path.isAbsolute(rawWorkdir)) {
    fail('E_PATH_NOT_ABSOLUTE', 'workdir 必须是绝对路径。');
  }
  const resolved = realpathOrSelf(rawWorkdir);
  for (const privateDir of [STATE_DIR, LEGACY_DIR].map(realpathOrSelf)) {
    if (isInside(resolved, privateDir) || isInside(privateDir, resolved)) fail('E_PERM','不能共享云桥运行数据或其父目录');
  }
  const roots = state.config.allowedRoots.map(realpathOrSelf).concat(readRoots());
  const hit = roots.find((root) => isInside(resolved, root));
  if (!hit) {
    const pendingId = registerPendingRoot(resolved);
    fail('E_PERM', 'workdir 不在允许访问的目录内：' + resolved + '（已在面板登记待授权请求 ' + pendingId + '；请让用户点一下「允许」，或用 list_roots 查看可用目录）');
  }
  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch {
    fail('E_NOT_FOUND', 'workdir 不存在：' + resolved);
  }
  if (!stat.isDirectory()) fail('E_NOT_DIR', 'workdir 不是目录：' + resolved);
  return resolved;
}

/** 相对路径解析到 workdir 内，穿越与符号链接逃逸一律拒绝。 */
function resolveWithin(workdir, rawTarget, options) {
  const opts = options || {};
  if (!rawTarget || typeof rawTarget !== 'string') {
    if (opts.allowEmpty) return workdir;
    fail('E_INVALID_ARGS', 'path 必填，且必须是 workdir 内的相对路径。');
  }
  if (path.isAbsolute(rawTarget)) {
    fail('E_PATH_NOT_ABSOLUTE', 'path 必须是相对路径，不接受绝对路径。');
  }
  if (rawTarget.split(/[\\/]+/).includes('..')) {
    fail('E_PATH_TRAVERSAL', 'path 不允许包含 ..');
  }
  const candidate = path.resolve(workdir, rawTarget);
  let existing = candidate;
  while (existing !== workdir) {
    try {
      const item = fs.lstatSync(existing);
      if (opts.forWrite && item.isSymbolicLink()) fail('E_PERM','不支持经符号链接写入');
      if (!isInside(fs.realpathSync(existing),workdir)) fail('E_PERM','路径越出工作目录');
      break;
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
      existing = path.dirname(existing);
    }
  }
  return candidate;
}

/* ------------------------------------------------------------------- git */

function runGit(workdir, args) {
  try {
    return execFileSync('git', ['-C', workdir].concat(args), {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    if (error && error.status === 0 && error.stdout) return String(error.stdout);
    const stderr = error && error.stderr ? String(error.stderr).trim() : String((error && error.message) || error);
    if (/not a git repository/i.test(stderr)) fail('E_NOT_A_REPO', 'workdir 不是 git 仓库：' + workdir);
    fail('E_GIT_FAILED', 'git 执行失败：' + stderr.slice(0, 500));
  }
}

const DEFAULT_EXCLUDES = [
  ':(exclude)**/package-lock.json',
  ':(exclude)**/pnpm-lock.yaml',
  ':(exclude)**/yarn.lock',
  ':(exclude)**/Cargo.lock',
  ':(exclude)**/poetry.lock',
  ':(exclude)**/uv.lock',
  ':(exclude)**/go.sum',
  ':(exclude)**/dist/**',
  ':(exclude)**/build/**',
  ':(exclude)**/.next/**',
  ':(exclude)**/node_modules/**',
  ':(exclude)**/target/debug/**',
];

function countLines(text) {
  if (!text) return 0;
  return text.split('\n').length;
}

/* ------------------------------------------------------------ host 桥 */

function hostBridge() {
  if (typeof cindy === 'undefined' || !cindy || !cindy.host || typeof cindy.host.call !== 'function') return null;
  return cindy.host;
}

function unwrapToolResult(result) {
  if (!result) return null;
  if (result.isError) {
    fail('E_HOST_TOOL_ERROR', JSON.stringify(result.content || result).slice(0, 500));
  }
  if (Array.isArray(result.content)) {
    const textPart = result.content.find((part) => part && part.type === 'text' && typeof part.text === 'string');
    if (textPart) {
      try {
        return JSON.parse(textPart.text);
      } catch {
        return { text: textPart.text };
      }
    }
  }
  return result;
}

async function hostCall(server, tool, args) {
  const host = hostBridge();
  if (!host) fail('E_NO_HOST_BRIDGE', '当前宿主未向 Node worker 提供 cindy.host.call；需要用 main.js 转发。');
  let result;
  try {
    result = await host.call(server, tool, args || {});
  } catch (error) {
    fail('E_HOST_CALL_FAILED', String((error && error.message) || error));
  }
  return unwrapToolResult(result);
}

function activeShares() {
  return state.config.shares.filter(s => !s.until || s.until > Date.now());
}

function readRoots() {
  const shared = activeShares().filter(s => ['discuss','execute'].includes(s.mode) && s.dir);
  return [...new Set(shared.map(s => s.dir))];
}

function access(session) {
  const id = session.id;
  const shares = activeShares();
  const personal = shares.find(s => s.id === id);
  const project = shares.find(s => !s.id && samePath(s.dir, session.workingDir) &&
    (s.future || s.ids.includes(id)));
  const grant = personal || project;
  const legacyRead = state.config.sessionWhitelist.includes(id);
  const legacySend = state.config.writableSessions.includes(id);
  const mode = grant?.mode || (legacyRead ? 'chat' : 'off');
  const readable = mode !== 'off';
  return {
    mode, readable, writable: grant ? mode === 'execute' : legacySend,
    origin: personal ? 'session' : project ? 'project' : 'default',
    until: grant?.until || null,
    workdir: readable && mode !== 'chat' && samePath(grant.dir, session.workingDir) ? grant.dir : null,
    task_id: state.config.cloudTasks.includes(id) && readable ? id : undefined,
  };
}

async function sessionsIn(dir, limit = Infinity, stopAtId) {
  const all = [];
  let cursor;
  do {
    const page = await hostCall('cindy_helper','list_sessions',{
      limit: Math.min(200,limit-all.length), time_field:'activity',
      ...(dir ? {workdir:dir} : {}), ...(cursor ? {cursor} : {}),
    });
    if (!Array.isArray(page?.sessions)) fail('E_HISTORY','无法读取会话列表');
    all.push(...page.sessions);
    if (!page.hasMore || all.length >= limit || (stopAtId && page.sessions.some(s=>s.id===stopAtId))) break;
    if (!page.nextCursor || cursor === page.nextCursor) fail('E_HISTORY','无法继续读取会话列表');
    cursor = page.nextCursor;
  } while (true);
  return all;
}

async function sessionById(id) {
  if (!id || typeof id !== 'string' || id.includes('::')) fail('E_INVALID_ARGS','需要本机会话 ID');
  const session = (await sessionsIn(null, Infinity, id)).find(s => s.id === id);
  if (!session) fail('E_NOT_AUTHORIZED','未找到可访问的会话');
  return session;
}

async function shareStatus({sessionId}) {
  const session = await sessionById(sessionId);
  return { title:session.title, session_id:session.id, ...access(session) };
}

async function setSharing({sessionId, scope='session', mode, hours, future=false, dir, remote}) {
  if (!['session','project'].includes(scope) || !['off','inherit','chat','discuss','execute'].includes(mode))
    fail('E_INVALID_ARGS','共享范围或权限无效');
  if (hours != null && (!Number.isInteger(hours) || hours<1 || hours>720)) fail('E_INVALID_ARGS','有效期应为 1–720 小时');
  const project = scope === 'project';
  const session = sessionId ? await sessionById(sessionId) : null;
  if (!project && !session) fail('E_INVALID_ARGS','需要会话');
  const root = session ? session.workingDir : dir;
  const files = mode === 'discuss' || mode === 'execute';
  if ((project || files) && !root) fail('E_NO_ROOT','当前会话没有项目目录');
  if ((project || files) && !['off','inherit'].includes(mode) && (remote || !isRealLocalDir(root)))
    fail('E_NO_ROOT','请使用本机实际项目目录');
  const members = project && !future && !['off','inherit'].includes(mode) ? await sessionsIn(root) : [];
  const shares = activeShares().filter(s => project ? s.id || !samePath(s.dir, root) : s.id !== sessionId);
  const until = hours && mode !== 'off' ? Date.now()+hours*3600000 : null;
  if (mode !== 'inherit' && !(project && mode === 'off')) {
    if (project) shares.push({dir:root, mode, future:future===true, ids:members.map(s=>s.id), until});
    else shares.push({id:sessionId, dir:files ? root : null, mode, until});
  }
  const patch = { shares };
  if (!project) {
    patch.sessionWhitelist = state.config.sessionWhitelist.filter(id => id !== sessionId);
    patch.writableSessions = state.config.writableSessions.filter(id => id !== sessionId);
  }
  saveConfig(patch);
  return { scope, mode, until, ...(project ? {dir:root, future:future===true, selected:members.length} :
    {session_id:sessionId, effective:access(session)}), independent_file_access:!!root && state.config.allowedRoots.some(r=>isInside(root,realpathOrSelf(r))) };
}

function sessionView(session, local=false) {
  const rights = access(session);
  return {
    session_id: session.id, title:session.title, status:session.status,
    agent_kind:session.agentKind, model:session.model, message_count:session.messageCount,
    last_activity_at:session.lastActivityAt, ...rights,
    ...(local ? {workdir:session.workingDir} : {}),
  };
}

async function toolListSessions(args) {
  const all = await sessionsIn();
  const visible = all.map(s=>sessionView(s)).filter(s => s.readable || s.writable);
  const offset = Math.max(0,Number(args.cursor)||0);
  const sessions = visible.slice(offset,offset+Math.min(100,Math.max(1,Number(args.limit)||20)));
  const more = offset+sessions.length < visible.length;
  return {count:sessions.length, sessions, has_more:more, next_cursor:more?String(offset+sessions.length):null};
}

function projectDirs() {
  const dirs = [...state.config.allowedRoots.map(realpathOrSelf), ...readRoots(),
    ...activeShares().filter(s=>!s.id).map(s=>s.dir)];
  return dirs.filter((dir, index) => dir && !dirs.slice(0, index).some(seen => samePath(seen, dir)));
}

async function listProjects() {
  const sessions = (await sessionsIn()).filter(s=>access(s).readable).map(s=>({...sessionView(s),workdir:s.workingDir}));
  return {
    projects:projectDirs().map(dir=>({
      workdir:dir, name:path.basename(dir), files:canReadDir(dir),
      sessions:sessions.filter(s=>samePath(s.workdir,dir)).map(s=>s.session_id),
    })),
    tasks:sessions.filter(s=>s.task_id).map(s=>({task_id:s.task_id,title:s.title,status:s.status,workdir:s.workdir,can_continue:s.writable})),
  };
}

function canReadDir(dir) {
  return [...state.config.allowedRoots.map(realpathOrSelf), ...readRoots()].some(r=>isInside(dir,r));
}

async function projectContext({workdir}) {
  if (!projectDirs().some(dir => samePath(dir, workdir))) fail('E_NOT_AUTHORIZED','请使用 list_projects 返回的项目目录');
  const members = await sessionsIn(workdir);
  const sessions = members.map(s=>sessionView(s)).filter(s=>s.readable);
  const recent = [];
  for (const s of sessions.slice(0,3)) {
    const page = await toolGetContext({session_id:s.session_id, limit:5}, ['user','assistant','error'], members.find(m=>m.id===s.session_id));
    recent.push({session_id:s.session_id,messages:page.messages.map(m=>({...m,text:m.text.slice(0,900)}))});
  }
  let git = null, entries = [];
  if (canReadDir(workdir)) {
    const dir = resolveWorkdir(workdir);
    entries = toolListDir({workdir:dir,limit:40}).entries.map(e=>e.name);
    try { git = runGit(dir,['status','--short','--branch','--','.']).slice(0,4000); }
    catch (e) { if (e.code !== 'E_NOT_A_REPO') git = e.message; }
  }
  return {workdir,git,entries,sessions,recent,hint:'用 get_context 分页读原文，get_diff 审查改动。'};
}

async function searchContext(args) {
  const query = String(args.query||'').trim();
  if (!query || query.length>256) fail('E_INVALID_ARGS','请输入 1–256 字的搜索内容');
  if (args.workdir && !projectDirs().some(dir => samePath(dir, args.workdir))) fail('E_NOT_AUTHORIZED','项目未共享');
  const sessions = await sessionsIn(args.workdir);
  const ids = sessions.filter(s=>access(s).readable).map(s=>s.id).sort();
  const offset = Math.max(0,parseInt(args.group,10)||0);
  const group = ids.slice(offset,offset+50);
  if (!group.length) return {hits:[]};
  const page = await hostCall('cindy_helper','search_chat_history',{
    query, session_ids:group, roles:['user','assistant'], context_radius:0, limit:10,
    ...(args.cursor ? {cursor:args.cursor} : {}),
  });
  const hits = (page.hits||[]).filter(h=>group.includes(h.sessionId)).map(h=>({
    session_id:h.sessionId, message_id:h.messageId, role:h.role, at:h.createdAt,
    text:String(h.context?.find(m=>m.id===h.messageId)?.content||'').slice(0,1600),
  }));
  return {hits,next_cursor:page.nextCursor||null,next_group:offset+50<ids.length ? offset+50 : null};
}

async function toolGetContext(args, roles=['user','assistant','error','ask_user'], member) {
  const sessionId = args.session_id ? String(args.session_id) : '';
  if (!sessionId) fail('E_INVALID_ARGS', 'session_id 必填。');
  if (!access(member || await sessionById(sessionId)).readable) {
    fail('E_NOT_AUTHORIZED', '请在 Cindy 对应会话中选择「共享给云端」。');
  }
  const limit = Math.min(Math.max(Number(args.limit) || 20, 1), 100);
  const order = args.order === 'asc' ? 'asc' : 'desc';
  const payload = await hostCall('cindy_helper', 'get_chat_history', {
    session_ids: [sessionId], roles, ...(args.cursor ? {cursor:args.cursor} : {}),
    limit,
    order,
  });
  const sessionMeta = (payload && payload.sessions && payload.sessions[sessionId]) || null;
  const messages = Array.isArray(payload && payload.messages) ? payload.messages : [];
  const normalized = messages.map((message) => {
    let text;
    if (typeof message.content === 'string') text = message.content;
    else if (message.content && typeof message.content.text === 'string') text = message.content.text;
    else text = JSON.stringify(message.content || '').slice(0, 2000);
    return {
      role: message.role,
      at: message.createdAt || null,
      text: text.length > 4000 ? text.slice(0, 4000) + '…[truncated]' : text,
    };
  });
  return {
    session_id: sessionId,
    title: sessionMeta && sessionMeta.title,

    agent_kind: sessionMeta && sessionMeta.agentKind,
    order,
    count: normalized.length,
    has_more: Boolean(payload && payload.hasMore),
    next_cursor: (payload && payload.nextCursor) || null,
    messages: normalized,
  };
}

/* --------------------------------------------------- 反向通道：宿主能力 */

let hostRequestSeq = 0;
const pendingHostRequests = new Map();

function requestHost(method, params, timeoutMs) {
  return new Promise((resolve, reject) => {
    const requestId = 'h' + (hostRequestSeq += 1) + '_' + crypto.randomBytes(3).toString('hex');
    const timer = setTimeout(() => {
      pendingHostRequests.delete(requestId);
      reject(new ToolError('E_HOST_TIMEOUT', '宿主响应超时：' + method));
    }, Math.max(5000, Math.min(timeoutMs || 60000, 300000)));
    pendingHostRequests.set(requestId, { resolve, reject, timer });
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      method: 'cindy/host-request',
      params: { requestId, method, params: params || {} },
    }) + '\n');
  });
}

function settleHostRequest(params) {
  const entry = pendingHostRequests.get(params && params.requestId);
  if (!entry) return { settled: false };
  pendingHostRequests.delete(params.requestId);
  clearTimeout(entry.timer);
  if (params.ok) entry.resolve(params.result);
  else entry.reject(new ToolError((params.error && params.error.code) || 'E_HOST_FAILED', (params.error && params.error.message) || '宿主调用失败'));
  return { settled: true };
}

async function toolDispatchTask(args) {
  const prompt = args.prompt ? String(args.prompt) : '';
  if (!prompt.trim()) fail('E_INVALID_ARGS', 'prompt 必填：请写清要在这个工作区完成什么。');
  if (args.task_id) return continueTask(args);
  const permissionMode = state.config.taskPermissionMode || 'ask';
  if (args.permission_mode && args.permission_mode !== permissionMode)
    fail('E_PERMISSION','请使用云桥本地设定的权限，云端不能更改权限');
  let route = state.config.modelRoute || null;
  if (args.model || args.provider_id || args.agent_kind || args.effort !== undefined) {
    route = Object.assign({ agentKind: 'pi', fastMode: false }, route || {}, {
      model: args.model ? String(args.model) : route && route.model,
      providerId: args.provider_id ? String(args.provider_id) : route && route.providerId,
      agentKind: args.agent_kind ? String(args.agent_kind) : (route && route.agentKind) || 'pi',
    });
    if (args.effort !== undefined) route.effort = String(args.effort);
  }
  const created = await requestHost('tasks/dispatch', {
    prompt,
    title: args.title ? String(args.title) : undefined,
    permissionMode,
    route,
  }, 180000);
  const id = created.task_id;
  if (!id) fail('E_TASK','任务未返回 ID');
  const share = {id, dir:created.workdir||null, mode:'execute'};
  saveConfig({cloudTasks:[...state.config.cloudTasks,id], shares:[...state.config.shares,share]});
  return created;
}

async function requireTask(id, write) {
  if (!state.config.cloudTasks.includes(id)) fail('E_NOT_AUTHORIZED','请使用 list_projects 中的云桥任务 ID');
  const rights = access(await sessionById(id));
  if (!rights.readable || (write && !rights.writable)) fail('E_NOT_AUTHORIZED','任务未授权或已撤销');
}

async function continueTask({task_id, prompt}) {
  await requireTask(task_id,true);
  if (!String(prompt||'').trim()) fail('E_INVALID_ARGS','需要后续指令');
  return requestHost('tasks/dispatch',{taskId:task_id,prompt:String(prompt)},120000);
}

async function archiveTask({task_id}) {
  await requireTask(task_id,true);
  await requestHost('tasks/archive',{taskId:task_id},30000);
  const shares = state.config.shares.filter(s=>s.id!==task_id);
  shares.push({id:task_id,mode:'off'});
  saveConfig({shares,cloudTasks:state.config.cloudTasks.filter(id=>id!==task_id)});
  return {archived:true,task_id};
}

async function toolGetTask(args) {
  const taskId = args.task_id ? String(args.task_id) : '';
  if (!taskId) fail('E_INVALID_ARGS', 'task_id 必填。');
  await requireTask(taskId,false);
  return requestHost('tasks/status', {
    taskId,
    runId: args.run_id ? String(args.run_id) : undefined,
    limit: Math.min(Math.max(Number(args.limit) || 10, 1), 50),
  }, 60000);
}

async function toolSendToSession(args) {
  const sessionId = args.session_id ? String(args.session_id) : '';
  const message = args.message ? String(args.message) : '';
  if (!sessionId) fail('E_INVALID_ARGS', 'session_id 必填：用 list_sessions 查到的会话 ID。');
  if (!message.trim()) fail('E_INVALID_ARGS', 'message 必填。');
  if (!access(await sessionById(sessionId)).writable) {
    fail('E_NOT_AUTHORIZED', '该会话未开启协同执行。');
  }
  if (state.config.cloudTasks.includes(sessionId)) return continueTask({task_id:sessionId,prompt:message});
  const result = await requestHost('agent/send_to_session', { sessionId, message: message.trim() }, 120000);
  return Object.assign({ session_id: sessionId }, result || {});
}

async function toolCancelTask(args) {
  const taskId = args.task_id ? String(args.task_id) : '';
  const runId = args.run_id ? String(args.run_id) : undefined;
  if (!taskId) fail('E_INVALID_ARGS', 'task_id 必填。');
  await requireTask(taskId,true);
  return requestHost('tasks/cancel', { taskId, runId }, 30000);
}

/* ----------------------------------------------------------------- tools */

function toolGetDiff(args) {
  const workdir = resolveWorkdir(args.workdir);
  const staged = args.staged === true;
  const maxChars = Math.min(Math.max(Number(args.max_chars) || state.config.maxDiffChars, 2000), 400000);
  const target = args.target ? String(args.target) : null;
  if (target && path.isAbsolute(target)) fail('E_PATH_NOT_ABSOLUTE', 'target 必须是相对 workdir 的路径。');

  if (target) resolveWithin(workdir,target);
  const status = runGit(workdir, ['status', '--porcelain=v1', '--branch','--','.']);
  const diffArgs = ['diff', '--no-color', '--no-ext-diff'];
  if (staged) diffArgs.push('--staged');
  if (target) diffArgs.push('--', ':(literal)' + target);
  else diffArgs.push('--', '.', ...DEFAULT_EXCLUDES);

  const diff = runGit(workdir, diffArgs);
  const files = status.split('\n').filter(Boolean).slice(0, 200);
  const truncated = diff.length > maxChars;

  const payload = {
    workdir,
    staged,
    target: target || null,
    status_summary: status.split('\n').slice(0, 60).join('\n'),
    changed_files: files,
    diff_chars: diff.length,
    truncated,
    diff: truncated ? diff.slice(0, maxChars) : diff,
  };
  if (truncated) {
    payload.hint = 'diff 超过 ' + maxChars + ' 字符已截断；请传 target 按单个文件读取，或调大 max_chars。';
  }
  return payload;
}

function toolReadFile(args) {
  const workdir = resolveWorkdir(args.workdir);
  const full = resolveWithin(workdir, args.path);
  let stat;
  try {
    stat = fs.statSync(full);
  } catch {
    fail('E_NOT_FOUND', '文件不存在：' + args.path);
  }
  if (!stat.isFile()) fail('E_NOT_FILE', '不是普通文件：' + args.path);
  if (stat.size > 8 * 1024 * 1024) fail('E_TOO_LARGE', '文件超过 8MB，拒绝读取：' + args.path);

  const raw = fs.readFileSync(full, 'utf8');
  const allLines = raw.split('\n');
  const total = allLines.length;
  const start = Math.max(1, Number(args.start_line) || 1);
  const requestedEnd = Number(args.end_line) || total;
  const end = Math.min(total, Math.max(start, requestedEnd), start + MAX_READ_LINES - 1);
  let slice = allLines.slice(start - 1, end).join('\n');
  let truncated = end < total;
  if (Buffer.byteLength(slice, 'utf8') > MAX_READ_BYTES) {
    slice = slice.slice(0, MAX_READ_BYTES);
    truncated = true;
  }
  return {
    workdir,
    path: args.path,
    start_line: start,
    end_line: end,
    total_lines: total,
    truncated,
    sha256: crypto.createHash('sha256').update(raw).digest('hex'),
    content: slice,
  };
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'target', '.venv', '__pycache__']);

function toolListDir(args) {
  const workdir = resolveWorkdir(args.workdir);
  const rel = args.path ? String(args.path) : '.';
  const dir = resolveWithin(workdir, rel, { allowEmpty: true });
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    fail('E_NOT_FOUND', '目录不存在：' + rel);
  }
  const limit = Math.min(Math.max(Number(args.limit) || 200, 1), 500);
  const items = [];
  for (const entry of entries) {
    if (items.length >= limit) break;
    if (SKIP_DIRS.has(entry.name)) continue;
    let size = null;
    if (entry.isFile()) {
      try { size = fs.statSync(path.join(dir, entry.name)).size; } catch { size = null; }
    }
    items.push({
      name: entry.name,
      type: entry.isDirectory() ? 'dir' : entry.isFile() ? 'file' : 'other',
      size,
    });
  }
  return { workdir, path: rel, count: items.length, truncated: entries.length > items.length, entries: items };
}

async function toolListRoots() {

  return {
    allowed_roots: state.config.allowedRoots,
    session_roots: readRoots(),
    enable_write: state.config.enableWrite,
    pending_approvals: state.pendingRoots.map((item) => ({ id: item.id, path: item.path, tool: item.tool })),
    hint: 'workdir 必须是上面某个目录本身或其子目录；相对 path 一律相对 workdir 解析。',
  };
}

const FIND_SKIP = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'target', '.venv', '__pycache__', '.turbo', 'coverage']);

function toolFindFiles(args) {
  const workdir = resolveWorkdir(args.workdir);
  const query = String(args.query || '').trim().toLowerCase();
  if (!query) fail('E_INVALID_ARGS', 'query 必填：文件名关键字或扩展名，例如 .ts 或 mcp。');
  const maxResults = Math.min(Math.max(Number(args.limit) || 50, 1), 200);
  const maxDepth = Math.min(Math.max(Number(args.max_depth) || 5, 1), 10);
  const results = [];
  let visited = 0;

  const walk = (dir, depth) => {
    if (results.length >= maxResults || depth > maxDepth || visited > 4000) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (results.length >= maxResults || visited > 4000) return;
      if (entry.name.startsWith('.') && entry.name !== '.env.example') continue;
      if (FIND_SKIP.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      visited += 1;
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile() && entry.name.toLowerCase().includes(query)) {
        let size = null;
        try { size = fs.statSync(full).size; } catch { size = null; }
        results.push({ path: path.relative(workdir, full), size });
      }
    }
  };

  walk(workdir, 1);
  return {
    workdir,
    query,
    count: results.length,
    truncated: results.length >= maxResults,
    files: results,
  };
}

function toolWriteFile(args) {
  if (!state.config.enableWrite) {
    fail('E_DISABLED', '写入能力未开启：请在插件设置里打开「允许云端写入文件」。');
  }
  const workdir = resolveWorkdir(args.workdir);
  if (!state.config.allowedRoots.some(r=>isInside(workdir,realpathOrSelf(r)))) fail('E_READ_ONLY','共享目录只读，直接写入需要独立的目录白名单');
  const full = resolveWithin(workdir, args.path, { forWrite: true });
  const content = typeof args.content === 'string' ? args.content : null;
  if (content === null) fail('E_INVALID_ARGS', 'content 必须是字符串。');

  if (args.create_dirs !== false) {
    fs.mkdirSync(path.dirname(full), { recursive: true });
  }
  const existed = fs.existsSync(full);
  const before = existed ? fs.readFileSync(full, 'utf8') : '';
  fs.writeFileSync(full, content, 'utf8');

  const beforeLines = countLines(before);
  const afterLines = countLines(content);
  return {
    workdir,
    path: args.path,
    created: !existed,
    updated: existed && before !== content,
    unchanged: existed && before === content,
    bytes: Buffer.byteLength(content, 'utf8'),
    line_delta: afterLines - beforeLines,
  };
}

/* ---------------------------------------------------------------- tunnel */

const QUICK_URL_PATTERN = /https:\/\/[a-z0-9][a-z0-9-]*\.trycloudflare\.com/;
const NAMED_READY_PATTERN = /Registered tunnel connection/;

function pushTunnelLog(line) {
  state.tunnel.stderrTail.push(line.slice(0, 400));
  if (state.tunnel.stderrTail.length > 40) state.tunnel.stderrTail.shift();
}

function tunnelSnapshot() {
  return {
    mode: state.tunnel.mode,
    status: state.tunnel.status,
    publicUrl: state.tunnel.publicUrl,
    verified: state.tunnel.verified,
    pid: state.tunnel.pid,
    uptimeSec: state.tunnel.startedAt ? Math.round((Date.now() - state.tunnel.startedAt) / 1000) : null,
    lastError: state.tunnel.lastError,
    retryAt: state.tunnel.retryAt,
    retryCount: state.tunnel.retryCount,
    stderrTail: state.tunnel.stderrTail.slice(-6),
  };
}

function stopTunnel() {
  const previous = state.tunnel;
  state.tunnel = idleTunnel(); // 先失效旧实例，再终止进程，避免迟到的 exit 和探测结果污染新通道。
  clearTimeout(previous.retryTimer);
  previous.cancel?.();
  const child = previous.child;
  if (!child) return;
  try {
    if (child.pid && process.platform !== 'win32') process.kill(-child.pid, 'SIGTERM');
    else child.kill('SIGTERM');
  } catch (error) {
    log('tunnel kill failed:', String((error && error.message) || error));
  }
}

function writeNamedConfig(tunnel) {
  const file = path.join(STATE_DIR, 'cloudflared-named.yml');
  fs.writeFileSync(file, [
    '# managed by cloud-bridge (named tunnel)',
    'tunnel: ' + JSON.stringify(tunnel.tunnelId),
    'credentials-file: ' + JSON.stringify(tunnel.credentialsFile),
    'no-autoupdate: true',
    'ingress:',
    '  - hostname: ' + JSON.stringify(tunnel.hostname),
    '    service: http://' + HOST + ':' + PORT,
    '  - service: http_status:404',
    '',
  ].join('\n'), { encoding: 'utf8', mode: 0o600 });
  return file;
}

function verifyPublicUrl(url, attempts, current) {
  const max = attempts || 5;
  return new Promise((resolve) => {
    let tries = 0;
    const errors = [];
    const attempt = () => {
      if (current !== state.tunnel || url !== current.publicUrl) return resolve({ok:false,error:'tunnel_changed'});
      tries += 1;
      const request = https.get(url.replace(/\/$/, '') + '/healthz', { timeout: 6000 }, (res) => {
        let body = '';
        res.on('data', (chunk) => { if (body.length < 4096) body += chunk; });
        res.on('error', () => resolve({ok:false,error:'public_url_unreachable'}));
        res.on('end', () => {
          try {
            const parsed = JSON.parse(body);
            if (res.statusCode === 200 && parsed?.ok && parsed.plugin === PLUGIN_ID && parsed.version === VERSION) {
              resolve({ ok: true, body: parsed });
              return;
            }
            errors.push('http ' + res.statusCode + ' body=' + body.slice(0, 100));
          } catch {
            errors.push('http ' + res.statusCode + ' non-json=' + body.slice(0, 100));
          }
          retry();
        });
      });
      request.on('timeout', () => request.destroy(new Error('timeout')));
      request.on('error', (error) => {
        errors.push(String((error && (error.code || error.message)) || error));
        retry();
      });
    };
    const retry = () => {
      if (tries >= max) {
        resolve({ ok: false, error: 'public_url_unreachable', attempts: tries, errors: errors.slice(-3) });
        return;
      }
      setTimeout(attempt, 2000);
    };
    attempt();
  });
}

async function checkTunnel(url, current = state.tunnel) {
  if (!url) return {ok:false, error:'no_public_url'};
  const check = await verifyPublicUrl(url, 5, current).catch(() => ({ok:false, error:'invalid_public_url'}));
  if (state.tunnel !== current || current.publicUrl !== url) return {ok:false, error:'tunnel_changed'};
  current.verified = check.ok;
  current.lastError = check.ok ? null : check.error;
  return check;
}

function startTunnel(options = {}, failures = 0) {
  if (!state.listening) return Promise.resolve({ok:false,error:'云桥尚未监听，请检查端口是否被占用'});
  const cfg = resolvedTunnel(options);
  const mode = cfg.mode;
  const previous = state.tunnel;
  if (previous.mode === mode && previous.child) {
    return Promise.resolve({ok:previous.verified, reused:true, publicUrl:previous.publicUrl, error:previous.lastError || (previous.verified ? undefined : '连接中'), tunnel:tunnelSnapshot()});
  }
  stopTunnel();
  const current = state.tunnel;
  Object.assign(current, {mode, status:'starting', retryCount:failures});
  const permanentError = error => {
    Object.assign(current,{status:'error', lastError:error});
    return {ok:false, error, tunnel:tunnelSnapshot()};
  };
  const expectedUrl = cfg.hostname ? 'https://' + cfg.hostname : cfg.publicUrl;
  if (!['named','quick','external'].includes(mode)) return Promise.resolve(permanentError('未知通道模式'));
  if (mode !== 'quick' && !/^https:\/\/[a-z0-9.-]+\/?$/i.test(expectedUrl)) {
    return Promise.resolve(permanentError('请填写公网域名'));
  }
  if (mode === 'external') {
    Object.assign(current,{status:'running',publicUrl:expectedUrl,startedAt:Date.now()});
    return checkTunnel(expectedUrl,current).then(check => ({...check, mode, publicUrl:expectedUrl, verified:check.ok, tunnel:tunnelSnapshot()}));
  }

  return new Promise(resolve => {
    let timer;
    function finish(payload) {
      clearTimeout(timer);
      current.cancel = null;
      resolve({...payload, tunnel:tunnelSnapshot()});
    }
    current.cancel = () => finish({ok:false,error:'tunnel_stopped'});
    function disconnected(reason, permanent = false) {
      if (state.tunnel !== current || current.retryTimer) return;
      const stable = current.startedAt && Date.now() - current.startedAt >= 60000;
      Object.assign(current,{child:null, pid:null, publicUrl:null, startedAt:null, verified:false, lastError:reason});
      if (permanent) return finish(permanentError(reason));
      const count = stable ? 1 : failures + 1;
      const delay = Math.min(60000, 2000 * 2 ** (count - 1));
      Object.assign(current,{status:'retrying', retryAt:Date.now()+delay, retryCount:count});
      current.retryTimer = setTimeout(() => {
        if (state.tunnel === current) startTunnel(options, count);
      }, delay);
      log('tunnel disconnected:', reason, 'retry in', delay, 'ms');
      finish({ok:false,error:reason});
    }

    let child;
    try {
      let args, env = {...process.env};
      delete env.TUNNEL_TOKEN;
      delete env.TUNNEL_TOKEN_FILE;
      if (mode === 'named' && cfg.tunnelId && cfg.credentialsFile && fs.existsSync(cfg.credentialsFile)) {
        args = ['--config', writeNamedConfig(cfg), 'tunnel', 'run'];
      } else {
        if (mode === 'named' && !state.tunnelToken) return finish(permanentError(TUNNEL_HELP));
        const file = path.join(STATE_DIR, 'cloudflared-' + (mode === 'named' ? 'token' : 'quick') + '.yml');
        fs.writeFileSync(file, 'no-autoupdate: true\n', {mode:0o600});
        args = ['--config', file, 'tunnel'];
        if (mode === 'named') {
          env.TUNNEL_TOKEN = state.tunnelToken;
          args.push('run');
        } else {
          args.push('--url', 'http://' + HOST + ':' + PORT, '--no-autoupdate');
        }
      }
      child = spawn('cloudflared', args, {env, stdio:['ignore','pipe','pipe'], detached:true});
    } catch (error) {
      return disconnected(error.code || '启动失败', !['EAGAIN','EMFILE','ENFILE'].includes(error.code));
    }

    current.child = child;
    current.pid = child.pid || null;
    const active = () => state.tunnel === current && current.child === child;
    timer = setTimeout(() => {
      if (active() && current.status === 'starting') {
        // 仅回收由当前实例启动且一直未就绪的进程，等 exit 再安排下一次尝试。
        current.lastError = '等待通道连接超时';
        child.kill('SIGKILL');
      }
    }, Math.max(8000, Math.min(options.timeoutMs || 30000, 60000)));

    function markRunning(url) {
      if (current.status !== 'starting') return;
      clearTimeout(timer);
      Object.assign(current,{status:'running',publicUrl:url,startedAt:Date.now(),lastError:null});
      checkTunnel(url,current).then(check => {
        if (active()) finish({ok:check.ok,mode,publicUrl:url,verified:check.ok,error:check.error,detail:check.errors});
      });
    }

    for (const stream of [child.stdout, child.stderr]) {
      readline.createInterface({input:stream}).on('line', line => {
        if (!active() || !line.trim()) return;
        pushTunnelLog(line);
        if (mode === 'named' && NAMED_READY_PATTERN.test(line)) markRunning(expectedUrl);
        if (mode === 'quick') {
          const match = line.match(QUICK_URL_PATTERN);
          if (match) markRunning(match[0]);
        }
      });
    }
    child.on('error', error => {
      if (!active() || child.pid) return;
      const permanent = ['ENOENT','EACCES','ENOEXEC'].includes(error.code);
      disconnected(permanent ? 'cloudflared 未安装或不可执行' : error.code || '启动失败', permanent);
    });
    child.once('exit', (code,signal) => {
      if (active()) disconnected(current.status === 'starting' && current.lastError || 'cloudflared 退出 · ' + (signal || code));
    });
  });
}

/* ------------------------------------------------------------------- MCP */

const TOOL_DEFS = [
  {name:'list_projects',description:'优先发现已共享项目和云端任务。继续已有任务时用返回的 task_id，不要重复创建。',inputSchema:{type:'object',properties:{}}},
  {name:'get_project_context',description:'查看项目目录、Git 状态、关联会话及最近问答和报错。',inputSchema:{type:'object',properties:{workdir:{type:'string'}},required:['workdir']}},
  {name:'search_context',description:'在共享对话中检索历史决策。可按项目过滤，用 next_cursor 翻页，读完本组后用 next_group 切换下一组。',inputSchema:{type:'object',properties:{query:{type:'string'},workdir:{type:'string'},cursor:{type:'string'},group:{type:'integer'}},required:['query']}},
  {name:'continue_task',description:'继续已有云桥任务，沿用同一工作目录、历史、模型和权限。',inputSchema:{type:'object',properties:{task_id:{type:'string'},prompt:{type:'string'}},required:['task_id','prompt']}},
  {name:'archive_task',description:'仅在用户明确要求结束协作时归档空闲的云桥任务并撤销任务共享。',inputSchema:{type:'object',properties:{task_id:{type:'string'}},required:['task_id']}},
  {
    name: 'list_sessions',
    description: '仅列出共享的 Cindy 会话（标题、工作目录、模型、状态）；readable 表示是否已授权云端读取其上下文。',
    inputSchema: {
      type: 'object',
      properties: {
        cursor:{type:'string'}, limit: { type: 'number', description: '返回条数，默认 20，最大 100。' },
      },
    },
  },
  {
    name: 'get_context',
    description: '读取已授权会话的项目信息与最近若干条对话，用于理解用户当前在做的事。',
    inputSchema: {
      type: 'object',
      properties: {
        session_id: { type: 'string', description: '会话 ID，来自 list_sessions。' },
        limit: { type: 'number', description: '消息条数，默认 20，最大 100。' },
        cursor:{type:'string'}, order: { type: 'string', enum: ['desc', 'asc'], description: '排序，desc 最新在前（默认）。' },
      },
      required: ['session_id'],
    },
  },
  {
    name: 'dispatch_task',
    description: '仅新项目首次使用，创建独立工作区。已有任务请用 continue_task 或传 task_id。用 get_task 查询结果。',
    inputSchema: {
      type: 'object',
      properties: {
        prompt: { type: 'string', description: '要执行的任务内容，写清目标与约束。' },
        title: { type: 'string', description: '任务标题，省略时自动生成。' },
        task_id: {type:'string', description:'已有任务 ID，填写后继续原任务。'},
        model: { type: 'string', description: '指定模型名，省略用插件配置的默认模型。' },
        provider_id: { type: 'string', description: '指定 provider，省略用插件配置的默认 provider。' },
        agent_kind: { type: 'string', description: '指定执行引擎，默认取插件配置（pi）。' },
        effort: { type: 'string', description: '推理档，传空字符串表示不带该字段。' },
      },
      required: ['prompt'],
    },
  },
  {
    name: 'send_to_session',
    description: '向已授权接管的现有会话追加一条指令（高风险，默认关闭，需在插件设置里逐会话开启）。',
    inputSchema: {
      type: 'object',
      properties: {
        session_id: { type: 'string', description: '目标会话 ID。' },
        message: { type: 'string', description: '要发进该会话的原文。' },
      },
      required: ['session_id', 'message'],
    },
  },
  {
    name: 'get_task',
    description: '查询派活任务的运行状态、进度与最近对话。',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string', description: 'dispatch_task 返回的 task_id。' },
        run_id: { type: 'string', description: '指定某次运行，省略取最近一次。' },
        limit: { type: 'number', description: '返回多少条消息，默认 10。' },
      },
      required: ['task_id'],
    },
  },
  {
    name: 'cancel_task',
    description: '停止某次派活运行（只撤回本次输入，不影响用户后续操作）。',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string', description: '任务 ID。' },
        run_id: { type: 'string', description: '要停止的运行，省略取最近一次。' },
      },
      required: ['task_id'],
    },
  },
  {
    name: 'get_diff',
    description: '获取工作区的 git 状态与 diff，供审查。默认排除锁文件与构建产物；超过阈值会截断并提示按单文件读取。',
    inputSchema: {
      type: 'object',
      properties: {
        workdir: { type: 'string', description: '仓库绝对路径，必须在插件白名单内。' },
        staged: { type: 'boolean', description: 'true 只看已暂存改动，默认 false。' },
        target: { type: 'string', description: '只看某个相对路径，例如 src/app.ts。' },
        max_chars: { type: 'number', description: 'diff 最大字符数，默认取插件配置。' },
      },
      required: ['workdir'],
    },
  },
  {
    name: 'read_file',
    description: '读取工作区内某个文件的内容，可指定行区间，返回总行数、截断标记与 sha256。',
    inputSchema: {
      type: 'object',
      properties: {
        workdir: { type: 'string', description: '仓库绝对路径，必须在白名单内。' },
        path: { type: 'string', description: '相对 workdir 的文件路径。' },
        start_line: { type: 'number', description: '起始行，从 1 开始。' },
        end_line: { type: 'number', description: '结束行，含该行。' },
      },
      required: ['workdir', 'path'],
    },
  },
  {
    name: 'list_dir',
    description: '列出工作区内某个目录的条目（名称、类型、大小），自动跳过 node_modules/.git 等噪音目录。',
    inputSchema: {
      type: 'object',
      properties: {
        workdir: { type: 'string', description: '仓库绝对路径，必须在白名单内。' },
        path: { type: 'string', description: '相对 workdir 的目录，省略为仓库根。' },
        limit: { type: 'number', description: '最多返回多少条，默认 200。' },
      },
      required: ['workdir'],
    },
  },
  {
    name: 'list_roots',
    description: '列出当前允许云端访问的目录（白名单 + 已授权会话的工作目录），以及待用户批准的目录请求。所有 workdir 都必须落在这些目录里。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'find_files',
    description: '在工作区内按文件名关键字或扩展名搜索文件，自动跳过 node_modules/.git/dist 等目录。',
    inputSchema: {
      type: 'object',
      properties: {
        workdir: { type: 'string', description: '仓库绝对路径，必须在允许目录内。' },
        query: { type: 'string', description: '文件名关键字或扩展名，例如 mcp 或 .ts。' },
        max_depth: { type: 'number', description: '最大递归深度，默认 5。' },
        limit: { type: 'number', description: '最多返回多少条，默认 50。' },
      },
      required: ['workdir', 'query'],
    },
  },
  {
    name: 'write_file',
    description: '写入或更新工作区内的文件（需在插件设置中开启写入权限），返回字节数与行数变化。',
    inputSchema: {
      type: 'object',
      properties: {
        workdir: { type: 'string', description: '仓库绝对路径，必须在白名单内。' },
        path: { type: 'string', description: '相对 workdir 的文件路径。' },
        content: { type: 'string', description: '完整的新文件内容。' },
        create_dirs: { type: 'boolean', description: '是否自动创建父目录，默认 true。' },
      },
      required: ['workdir', 'path', 'content'],
    },
  },
  {
    name: 'get_tunnel_status',
    description: '查看公网通道状态与地址；action=start 建立通道，stop 关闭，verify 做一次全链路自检。',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['status', 'start', 'stop', 'verify'], description: '默认 status。' },
        mode: { type: 'string', enum: ['named', 'quick', 'external'], description: '省略沿用已保存的模式。' },
      },
    },
  },
];

const TOOL_HANDLERS = {
  list_projects:listProjects, get_project_context:projectContext, search_context:searchContext,
  continue_task:continueTask, archive_task:archiveTask,
  get_diff: toolGetDiff,
  read_file: toolReadFile,
  list_dir: toolListDir,
  write_file: toolWriteFile,
  list_roots: toolListRoots,
  find_files: toolFindFiles,
  list_sessions: toolListSessions,
  get_context: toolGetContext,
  dispatch_task: toolDispatchTask,
  send_to_session: toolSendToSession,
  get_task: toolGetTask,
  cancel_task: toolCancelTask,
  get_tunnel_status: async (args) => {
    const action = args && args.action ? String(args.action) : 'status';
    if (action === 'start') return startTunnel({ mode: args.mode });
    if (action === 'stop') return methods['tunnel/stop']();
    if (action === 'verify') {
      if (!state.tunnel.publicUrl) return { ok: false, error: 'no_public_url' };
      return checkTunnel(state.tunnel.publicUrl);
    }
    return tunnelSnapshot();
  },
};

function toolResult(payload, isError) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    isError: isError === true,
  };
}

function recordAudit(name, ok, startedAt, extra) {
  state.audit.push(Object.assign({
    at: new Date().toISOString(),
    tool: name,
    ok,
    ms: Date.now() - startedAt,
  }, extra || {}));
  if (state.audit.length > 30) state.audit.shift();
}

async function callTool(name, args, clientId) {
  const source = clientId ? clientInfo.get(clientId).name : 'Cindy';
  if (clientId && !permitted(clients.get(clientId),name)) {
    recordAudit(typeof name==='string'?name.slice(0,60):'unknown',false,Date.now(),{source,error:'E_CLIENT_PERMISSION'});
    return toolResult({error:'E_CLIENT_PERMISSION',message:'当前客户端未获此权限，请在本机云桥中设置。'},true);
  }
  if (clientId) {
    args = {...args};
    if (name==='dispatch_task' || name==='continue_task' || name==='send_to_session') {
      const field = name==='send_to_session'?'message':'prompt';
      if (typeof args[field]==='string' && args[field].trim()) args[field]='【'+source+'】'+args[field];
      for (const key of ['agent_kind','provider_id','model','effort']) delete args[key];
    }
  }
  const handler = Object.hasOwn(TOOL_HANDLERS,name) && TOOL_HANDLERS[name];
  if (!handler) return toolResult({ error: 'TOOL_NOT_FOUND', name }, true);
  const startedAt = Date.now();
  state.currentTool = name;
  try {

    const result = await handler(args || {});
    if (clientId && name==='list_roots') result.enable_write=permitted(clients.get(clientId),'write_file');
    if (clientId && !permitted(clients.get(clientId),'dispatch_task')) {
      for (const item of [...(result.sessions||[]), ...(result.tasks||[])]) {
        if ('writable' in item) item.writable=false;
        if ('can_continue' in item) item.can_continue=false;
        if (clients.get(clientId).mode==='chat') item.workdir=null;
      }

    }
    recordAudit(name, true, startedAt, { source });
    return toolResult(result);
  } catch (error) {
    if (error instanceof ToolError) {
      recordAudit(name, false, startedAt, { source, error: error.code });
      return toolResult({ error: error.code, message: error.message }, true);
    }
    log('tool error', name, String((error && error.stack) || error));
    recordAudit(name, false, startedAt, { source, error: 'INTERNAL' });
    return toolResult({ error: 'INTERNAL', message: String((error && error.message) || error) }, true);
  }
}

/* ------------------------------------------------------- HTTP / transport */

function corsHeaders() {
  return {
    'access-control-allow-origin': publicBase(),
    'access-control-allow-methods': 'GET, POST, OPTIONS, DELETE',
    'access-control-allow-headers': 'authorization, content-type, accept, mcp-session-id, mcp-protocol-version, last-event-id',
    'access-control-expose-headers': 'mcp-session-id, www-authenticate',
    'access-control-max-age': '86400',
  };
}

function sendJson(res, code, payload, extraHeaders) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(code, Object.assign({
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
  }, extraHeaders || {}));
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/* ------------------------------------------------------- OAuth 2.1 授权 */

const clientInfo = new Map([
  ['cloud-bridge', {name:'Gemini', callback:/^https:\/\/oauth-redirect\.googleusercontent\.com\/r\/[A-Za-z0-9_-]+$/}],
  ['cloud-bridge-chatgpt', {name:'ChatGPT', callback:/^https:\/\/chatgpt\.com\/(?:connector_platform_oauth_redirect|connector\/oauth\/[A-Za-z0-9_-]+)$/}],
]);
const randomKey = () => crypto.randomBytes(32).toString('base64url');
const digest = value => crypto.createHash('sha256').update(value).digest('base64url');
const pendingConsent = new Map();
const codes = new Map();
const streams = new Map();
const clients = new Map();
const permissions = ['off','chat','discuss','execute','write'];
const labels = ['已停用','仅读对话','参与讨论','协同执行','执行及直接写入'];
const CHAT = ['list_sessions','get_context','search_context'];
const READ = [...CHAT,'list_projects','get_project_context','list_roots','get_diff','list_dir','find_files','read_file','get_task'];
const EXECUTE = [...READ,'dispatch_task','continue_task','send_to_session','cancel_task','archive_task'];

function permitted(client, name) {
  const level = permissions.indexOf(client.mode);
  if (name === 'write_file') return level === 4 && state.config.enableWrite;
  return (level >= 3 ? EXECUTE : level === 2 ? READ : level === 1 ? CHAT : []).includes(name);
}

function persistClients() {
  const tmp = AUTH_FILE + '.' + process.pid;
  fs.writeFileSync(tmp,JSON.stringify([...clients]),{mode:0o600});
  fs.renameSync(tmp,AUTH_FILE);
}

if (fs.existsSync(AUTH_FILE)) {
  for (const [id,client] of JSON.parse(fs.readFileSync(AUTH_FILE,'utf8'))) {
    if (clientInfo.has(id) && typeof client.secret === 'string' && client.secret.length >= 32 && permissions.includes(client.mode)) clients.set(id,client);
  }
  if (clients.size !== clientInfo.size) throw new Error('云桥客户端配置异常，拒绝启动');
} else {
  clients.set('cloud-bridge',{secret:randomKey(),mode:'execute'});
  clients.set('cloud-bridge-chatgpt',{secret:randomKey(),mode:'discuss'});
  persistClients();
}

function clientSummary() {
  return [...clients].map(([id,c])=>({
    id, name:clientInfo.get(id).name, mode:c.mode, paired:!!c.redirect,
    active:c.grants?.some(g=>g.accessUntil>Date.now()) || false,
  }));
}

function manageClient({id,action,mode}) {
  const client = clients.get(id);
  if (!client) fail('E_CLIENT','未知客户端');
  if (action === 'secret' && client.mode !== 'off') return {secret:client.secret};
  if (action === 'rotate' || action === 'revoke' || (action === 'mode' && mode === 'off')) {
    clients.set(id,{secret:randomKey(),mode:action==='rotate'?client.mode:'off'});
    for (const map of [codes,pendingConsent]) for (const [key,item] of map) if (item.id === id) map.delete(key);
    for (const [res,owner] of streams) if (owner===id) res.end();
  } else if (action === 'mode' && permissions.includes(mode)) {
    client.mode = mode;
  } else fail('E_CLIENT','请先启用客户端并选择权限');
  persistClients();
  return {clients:clientSummary()};
}

function publicBase() {
  const t = state.config.tunnel;
  const url = state.tunnel.publicUrl || t.publicUrl || (t.hostname && 'https://' + t.hostname);
  if (url && /^https:\/\/[a-z0-9.-]+\/?$/i.test(url)) return new URL(url).origin;
  return 'http://' + HOST + ':' + PORT;
}

function sendHtml(res, code, html) {
  res.writeHead(code, {'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'referrer-policy':'no-referrer','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"});
  res.end(html);
}

function redirect(res, item, result) {
  const dest = new URL(item.redirect);
  if (item.state) dest.searchParams.set('state',item.state);
  dest.searchParams.set('iss',item.issuer);
  for (const [key,value] of Object.entries(result)) dest.searchParams.set(key,value);
  res.writeHead(302,{location:dest.href,'cache-control':'no-store'});
  res.end();
}

function equal(a,b) {
  if (!a || !b || typeof a !== 'string' || typeof b !== 'string') return false;
  const left=Buffer.from(a), right=Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left,right);
}

function issueTokens(res,id,scope,issuer) {
  const client = clients.get(id);
  const access = randomKey(), refresh = randomKey(), now = Date.now();
  client.grants = (client.grants || []).filter(g=>g.refreshUntil>now).slice(-7);
  client.grants.push({access:digest(access),refresh:digest(refresh),scope,issuer,
    accessUntil:now+3600000,refreshUntil:now+30*86400000});
  persistClients();
  logOauth('token_issued',{client_id:id});
  sendJson(res,200,{access_token:access,token_type:'Bearer',expires_in:3600,refresh_token:refresh,scope});
}

function remember(map,item) {
  for (const [key,value] of map) if (value.until <= Date.now()) map.delete(key);
  if (map.size >= 256) map.delete(map.keys().next().value);
  const key=randomKey();
  map.set(key,{...item,until:Date.now()+300000});
  return key;
}

function take(map,key) {
  const item=map.get(key);
  map.delete(key);
  if (!item || item.until<=Date.now() || item.issuer!==publicBase()) return null;
  const client=clients.get(item.id);
  if (!client || client.mode==='off' || (client.redirect && client.redirect!==item.redirect)) return null;
  return item;
}

function startConsent(res,params,base) {
  const id=params.get('client_id'), info=clientInfo.get(id),client=clients.get(id);
  const callback=params.get('redirect_uri')||'', scope=params.get('scope') || 'mcp';
  const challenge=params.get('code_challenge')||'';
  if (!client || client.mode==='off' || params.get('response_type')!=='code' ||
      !info.callback.test(callback) || (client.redirect && client.redirect!==callback) ||
      !/^[a-zA-Z0-9_-]{43}$/.test(challenge) || params.get('code_challenge_method')!=='S256' ||
      params.getAll('resource').some(v=>v!==base+'/mcp') ||
      !scope.split(' ').every(s=>['mcp','offline_access'].includes(s))) {
    logOauth('authorize_rejected',{client_id:info?id:null});
    return sendHtml(res,400,renderPage('无法授权','请核对客户端 ID、权限、回调地址及 PKCE S256。若已更换应用，请在云桥中重置对应密钥。'));
  }
  const nonce=remember(pendingConsent,{id,challenge,redirect:callback,state:params.get('state'),scope,issuer:base});
  res.setHeader('Set-Cookie','__Host-cloud-bridge='+nonce+'; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=300');
  logOauth('authorize_hit',{client_id:id});
  sendHtml(res,200,renderPage('授权云桥给 '+info.name,
    '<p>权限：'+labels[permissions.indexOf(client.mode)]+'</p><p class="meta">'+escapeHtml(callback)+'</p>'+
    '<form method="post" action="/authorize"><input type="hidden" name="nonce" value="'+nonce+'">'+
    '<button name="decision" value="allow">允许连接</button><button class="ghost" name="decision" value="deny">取消</button></form>'));
}

function exchange(req,res,form,base) {
  let id=form.get('client_id'), secret=form.get('client_secret');
  const basic=/^Basic (.+)$/i.exec(req.headers.authorization||'');
  if (basic) {
    const pair=Buffer.from(basic[1],'base64').toString('utf8').split(':');
    id=decodeURIComponent(pair.shift()); secret=decodeURIComponent(pair.join(':'));
  }
  const client=clients.get(id);
  if (!client || client.mode==='off' || !equal(client.secret,secret)) {
    logOauth('invalid_client',{client_id:client?id:null});
    return sendJson(res,401,{error:'invalid_client'});
  }
  if (form.getAll('resource').some(v=>v!==base+'/mcp')) return sendJson(res,400,{error:'invalid_target'});
  const grant=form.get('grant_type');
  if (grant==='authorization_code') {
    const verifier=form.get('code_verifier')||'';
    const item=take(codes,form.get('code'));
    if (!item || item.id!==id || item.redirect!==form.get('redirect_uri') ||
        !/^[a-zA-Z0-9._~-]{43,128}$/.test(verifier) || !equal(item.challenge,digest(verifier))) {
      return sendJson(res,400,{error:'invalid_grant'});
    }
    client.redirect=item.redirect;
    return issueTokens(res,id,item.scope,base);
  }
  if (grant==='refresh_token') {
    const hash=digest(form.get('refresh_token')||'');
    const item=client.grants?.find(g=>g.refresh===hash && g.refreshUntil>Date.now() && g.issuer===base);
    if (!item) return sendJson(res,400,{error:'invalid_grant'});
    client.grants=client.grants.filter(g=>g!==item);
    return issueTokens(res,id,item.scope,base);
  }
  return sendJson(res,400,{error:'unsupported_grant_type'});
}

function handleOauthRoute(req,res,url) {
  const base=publicBase(), route=url.split('?')[0];
  const scopes_supported=['mcp','offline_access'];
  if (['/.well-known/oauth-protected-resource','/.well-known/oauth-protected-resource/mcp'].includes(route)) {
    sendJson(res,200,{resource:base+'/mcp',authorization_servers:[base],bearer_methods_supported:['header'],scopes_supported});
  } else if (route==='/.well-known/oauth-authorization-server' || route==='/.well-known/openid-configuration') {
    sendJson(res,200,{issuer:base,authorization_endpoint:base+'/authorize',token_endpoint:base+'/token',
      authorization_response_iss_parameter_supported:true,response_types_supported:['code'],
      grant_types_supported:['authorization_code','refresh_token'],code_challenge_methods_supported:['S256'],
      token_endpoint_auth_methods_supported:['client_secret_post','client_secret_basic'],scopes_supported});
  } else if (route==='/authorize' && req.method==='GET') {
    startConsent(res,new URL(url,base).searchParams,base);
  } else if ((route==='/authorize'||route==='/token') && req.method==='POST') {
    readBody(req).then(raw=>{
      const form=new URLSearchParams(raw);
      if (route==='/token') return exchange(req,res,form,base);
      const nonce=form.get('nonce');
      if (!(req.headers.cookie||'').split(/;\s*/).includes('__Host-cloud-bridge='+nonce))
        return sendJson(res,400,{error:'invalid_request'});
      const item=take(pendingConsent,nonce);
      if (!item) return sendJson(res,400,{error:'invalid_request'});
      if (form.get('decision')!=='allow') return redirect(res,item,{error:'access_denied'});
      redirect(res,item,{code:remember(codes,item)});
    }).catch(()=>sendJson(res,400,{error:'invalid_request'}));
  } else return false;
  return true;
}

function authorized(req) {
  const match=/^Bearer ([A-Za-z0-9_-]{43})$/i.exec(req.headers.authorization||'');
  if (!match) return null;
  const hash=digest(match[1]);
  for (const [id,client] of clients) {
    if (client.mode!=='off' && client.grants?.some(g=>g.issuer===publicBase() && g.access===hash && g.accessUntil>Date.now())) return id;
  }
  return null;
}

function logOauth(event, detail) {
  state.oauthLog.push(Object.assign({ at: new Date().toISOString(), event }, detail || {}));
  if (state.oauthLog.length > 40) state.oauthLog.shift();
  log('[oauth]', event, JSON.stringify(detail || {}));
}

function escapeHtml(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function renderPage(title, inner) {
  return '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>' + escapeHtml(title) + '</title>' +
    '<style>body{font:14px/1.6 system-ui,-apple-system,"PingFang SC",sans-serif;max-width:520px;margin:48px auto;padding:0 20px;color:#1a1a1a}' +
    'button{font:inherit;padding:8px 18px;border-radius:8px;border:1px solid #d0d0cc;background:#1a1a1a;color:#fff;margin-right:8px;cursor:pointer}' +
    'button.ghost{background:#fff;color:#1a1a1a}code{background:#f2f2ef;padding:1px 5px;border-radius:4px}' +
    '.meta{color:#6b6b66;font-size:12px;word-break:break-all}</style>' +
    '<h2>' + escapeHtml(title) + '</h2>' + inner + '</body></html>';
}

async function handleMcp(req, res) {
  if (req.headers.origin && req.headers.origin !== publicBase()) {
    sendJson(res,403,{error:'origin_not_allowed'}); return;
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders());
    res.end();
    return;
  }
  if (req.method === 'HEAD') {
    res.writeHead(200, Object.assign({
      'content-type': 'application/json; charset=utf-8',
      'mcp-protocol-version': PROTOCOL_VERSION,
    }, corsHeaders()));
    res.end();
    return;
  }
  if (req.method !== 'POST' && req.method !== 'GET' && req.method !== 'DELETE') {
    sendJson(res, 405, { jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Method not allowed' } }, Object.assign({ allow: 'POST, GET, DELETE' }, corsHeaders()));
    return;
  }
  const clientId = authorized(req);
  if (!clientId) {
    state.authFailures += 1;
    const base = publicBase(req);
    res.writeHead(401, Object.assign({
      'content-type': 'application/json; charset=utf-8',
      'www-authenticate': 'Bearer resource_metadata="' + base + '/.well-known/oauth-protected-resource/mcp"',
    }, corsHeaders()));
    res.end(JSON.stringify({ error: 'unauthorized', hint: '请使用 OAuth 授权。' }));
    return;
  }
  if (req.method === 'GET') {
    // Streamable HTTP 的 SSE 下行通道：保持连接、定期心跳，没有服务端主动消息。
    const sessionId = String(req.headers['mcp-session-id'] || '') || ('sess_' + crypto.randomBytes(8).toString('hex'));
    res.writeHead(200, Object.assign({
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      'connection': 'keep-alive',
      'x-accel-buffering': 'no',
      'mcp-session-id': sessionId,
    }, corsHeaders()));
    streams.set(res,clientId);
    res.on('close',()=>streams.delete(res));
    res.write(': connected\n\n');
    const timer = setInterval(() => {
      if (authorized(req)!==clientId) return res.end();
      try { res.write(': ping ' + Date.now() + '\n\n'); } catch { /* closed */ }
    }, 15000);
    if (timer.unref) timer.unref();
    res.on('close', () => clearInterval(timer));
    return;
  }
  if (req.method === 'DELETE') {
    sendJson(res, 200, { ok: true }, corsHeaders());
    return;
  }
  let raw;
  try {
    raw = await readBody(req);
  } catch (error) {
    sendJson(res, 413, { error: 'payload_too_large' });
    return;
  }

  let message;
  try {
    message = JSON.parse(raw);
  } catch {
    sendJson(res, 200, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }

  if (authorized(req)!==clientId) return sendJson(res,401,{error:'unauthorized'});
  const client = clients.get(clientId);
  const { id, method, params } = message || {};
  const isNotification = id === undefined || id === null;

  if (isNotification) {
    sendJson(res, 202, { ok: true });
    return;
  }

  if (method === 'initialize') {
    const sessionId = 'sess_' + crypto.randomBytes(8).toString('hex');

    sendJson(res, 200, {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false, subscribe: false },
          prompts: { listChanged: false },
        },
        serverInfo: { name: PLUGIN_ID, version: VERSION },
        instructions: '先用 list_projects 找已有项目和任务，get_project_context 了解进展，search_context 查原文。只有新项目调用 dispatch_task，后续用 continue_task(task_id,prompt)，再用 get_task 查看结果。协同已有本地会话用 send_to_session。',
      },
    }, { 'mcp-session-id': sessionId });
    return;
  }

  if (method === 'ping') {
    sendJson(res, 200, { jsonrpc: '2.0', id, result: {} });
    return;
  }

  if (method === 'tools/list') {
    state.rpcLog.push({ at: new Date().toISOString(), method: 'tools/list', ok: true });
    const tools = TOOL_DEFS.filter(t=>permitted(client,t.name)).map(t=>({
      ...t, annotations:{readOnlyHint:READ.includes(t.name),destructiveHint:['write_file','cancel_task','archive_task'].includes(t.name),openWorldHint:!READ.includes(t.name)},
    }));
    const dispatch=tools.find(t=>t.name==='dispatch_task');
    if (dispatch) {
      dispatch.inputSchema=JSON.parse(JSON.stringify(dispatch.inputSchema));
      for (const key of ['agent_kind','provider_id','model','effort']) delete dispatch.inputSchema.properties[key];
    }
    sendJson(res, 200, { jsonrpc: '2.0', id, result: { tools } });
    return;
  }

  const EMPTY_RESULTS = {
    'resources/list': { resources: [] },
    'resources/templates/list': { resourceTemplates: [] },
    'prompts/list': { prompts: [] },
    'logging/setLevel': {},
    'completion/complete': { completion: { values: [], total: 0, hasMore: false } },
    'resources/subscribe': {},
    'resources/unsubscribe': {},
  };
  if (Object.hasOwn(EMPTY_RESULTS,method)) {
    state.rpcLog.push({ at: new Date().toISOString(), method, ok: true });
    if (state.rpcLog.length>40) state.rpcLog.shift();
    sendJson(res, 200, { jsonrpc: '2.0', id, result: EMPTY_RESULTS[method] });
    return;
  }

  if (method === 'tools/call') {
    state.rpcLog.push({ at: new Date().toISOString(), clientId, method: 'tools/call', name: typeof params?.name==='string'?params.name.slice(0,64):null });
    if (state.rpcLog.length>40) state.rpcLog.shift();
    const name = params && params.name;
    const args = (params && params.arguments) || {};
    const result = await callTool(name,args,clientId);
    if (authorized(req)!==clientId || !permitted(client,name) && !result.isError)
      return sendJson(res,401,{error:'unauthorized'});
    const text = result.content[0].text;
    if (Buffer.byteLength(text, 'utf8') > MAX_STDOUT_LINE) {
      sendJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: toolResult({ error: 'RESULT_TOO_LARGE', message: '结果过大，请缩小范围（例如按文件或行区间读取）。' }, true),
      });
      return;
    }
    sendJson(res, 200, { jsonrpc: '2.0', id, result });
    return;
  }

  sendJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + String(method) } });
}

function recordRequest(req, res, startedAt) {
  res.on('finish', () => {
    const url = (req.url || '/').split('?')[0];
    state.reqLog.push({
      at: new Date().toISOString(),
      method: req.method,
      path: url,
      status: res.statusCode,
      auth: req.headers.authorization ? 'present' : null,
      ms: Date.now() - startedAt,
    });
    if (state.reqLog.length > 40) state.reqLog.shift();
  });
}

function createServer() {
  return http.createServer((req, res) => {
    recordRequest(req, res, Date.now());
    state.requests += 1;
    state.lastRequestAt = Date.now();
    const url = req.url || '/';
    if (url === '/healthz' || url.startsWith('/healthz?')) {
      sendJson(res, 200, {
        ok: true,
        plugin: PLUGIN_ID,
        version: VERSION,
      });
      return;
    }
    if (url.startsWith('/.well-known/') || url.startsWith('/authorize') || url.startsWith('/token') || url.startsWith('/register')) {
      try {
        if (handleOauthRoute(req, res, url)) return;
      } catch {
        sendJson(res,400,{error:'invalid_request'});
        return;
      }
    }
    if ((url === '/' || url === '') && req.method === 'GET') {
      sendHtml(res, 200, renderPage('云桥', '<p>本机 Cindy 的 MCP 通道。</p><p class="meta">MCP 端点：<code>/mcp</code> · <code>' + 'Gemini / ChatGPT' + '</code></p>'));
      return;
    }
    if (url === '/mcp' || url.startsWith('/mcp?')) {
      handleMcp(req, res).catch((error) => {
        log('mcp handler error:', String((error && error.stack) || error));
        sendJson(res, 500, { error: 'internal' });
      });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });
}

const server = createServer();
server.on('error', (error) => {
  state.listening = false;
  state.listenError = String((error && error.message) || error);
  log('server error:', state.listenError);
  if (error.code === 'EADDRINUSE') setTimeout(() => server.listen(PORT, HOST), 5000);
});
/* 清理上次异常退出留下的同插件 cloudflared（宿主更新插件时旧 worker 被杀，子进程可能残留） */
function reapOrphanTunnels() {
  // 只处理本插件独占配置文件启动的进程，保留用户自己的 cloudflared。
  const files = [LEGACY_DIR, STATE_DIR].flatMap(dir =>
    ['named','quick','token'].map(kind => path.join(dir,'cloudflared-' + kind + '.yml')));
  try {
    const out = execFileSync('pgrep',['-fl','cloudflared'],{encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:2000});
    for (const line of out.split('\n')) {
      const match = /^(\d+)\s+(?:\S*\/)?cloudflared --config (.+) tunnel (?:run|--url)(?: |$)/.exec(line.trim());
      if (!match || !files.includes(match[2])) continue;
      try { process.kill(Number(match[1]),'SIGTERM'); } catch { /* 已退出 */ }
    }
  } catch { /* 没有匹配进程或平台不支持 pgrep */ }
}

server.on('listening', () => {
  state.listening = true;
  state.listenError = null;
  log('listening on http://' + HOST + ':' + PORT);
  reapOrphanTunnels();
});
server.listen(PORT, HOST);

/* ------------------------------------------------------- JSON-RPC 方法表 */

function probeSnapshot() {
  return {
    plugin: PLUGIN_ID,
    version: VERSION,
    pid: process.pid,
    host: HOST,
    port: PORT,
    listening: state.listening,
    listenError: state.listenError,
    uptimeSec: Math.round((Date.now() - state.startedAt) / 1000),
    requests: state.requests,
    authFailures: state.authFailures,
    lastRequestAt: state.lastRequestAt,
    clients:clientSummary(),
    audit: state.audit.slice(-12).reverse(),
    pendingRoots: state.pendingRoots,
    lastAuthTry: state.lastAuthTry || null,
    oauthLog: state.oauthLog.slice(-15).reverse(),
    reqLog: state.reqLog.slice(-15).reverse(),
    rpcLog: state.rpcLog.slice(-12).reverse(),
    oauthActive:clientSummary().filter(c=>c.active).length,
    sessionRoots: readRoots(),
    config: {
      allowedRoots: state.config.allowedRoots,
      enableWrite: state.config.enableWrite,
      maxDiffChars: state.config.maxDiffChars,
      shares: activeShares(),
      sessionWhitelist: state.config.sessionWhitelist,
      writableSessions: state.config.writableSessions,
      taskPermissionMode: state.config.taskPermissionMode,
      modelRoute: state.config.modelRoute,
      tunnel: {...state.config.tunnel, tokenConfigured:Boolean(state.tunnelToken)},
    },
    tunnel: Object.assign(tunnelSnapshot(), { tokenConfigured: Boolean(state.tunnelToken) }),
    tunnelTokenConfigured: Boolean(state.tunnelToken),
  };
}

const methods = {
  'sharing/status':shareStatus,
  'sharing/set':setSharing,
  'sharing/list':async ({limit})=>({sessions:(await sessionsIn(null,limit||50)).map(s=>sessionView(s,true))}),
  'probe/status': async () => probeSnapshot(),
  'config/get': async () => state.config,
  'config/apply': async (params) => saveConfig(params),
  'host/status': async () => ({ bridge: Boolean(hostBridge()) }),
  'clients/manage':async params=>manageClient(params),
  'tunnel/start': async (params) => startTunnel(params),
  'tunnel/stop': async () => { stopTunnel(); saveConfig({tunnel:{autoStart:false}}); return tunnelSnapshot(); },
  'tunnel/status': async () => tunnelSnapshot(),
  'tunnel/verify': async (params) => {
    const url = (params && params.publicUrl) || state.tunnel.publicUrl;
    if (!url) return { ok: false, error: 'no_public_url' };
    return checkTunnel(url);
  },
  'tunnel/configure': async (params, request) => {
    const secrets = (request && request.cindy && request.cindy.secrets) || {};
    const token = params && params.token ? String(params.token) : (secrets.tunnel_token || '');
    if (params.bootstrap) {
      state.tunnelToken = token;
      if (!state.listening) throw new Error('云桥尚未监听');
      if (state.config.tunnel.autoStart && state.tunnel.status === 'stopped') startTunnel();
      return tunnelSnapshot();
    }
    state.tunnelToken = token;
    const patch = { tunnel: Object.assign({}, state.config.tunnel) };
    if (params && params.mode) patch.tunnel.mode = params.mode === 'quick' ? 'quick' : params.mode === 'external' ? 'external' : 'named';
    if (params && params.replaceCredentials) { patch.tunnel.credentialsFile = ''; patch.tunnel.tunnelId = ''; }
    if (params && typeof params.hostname === 'string') patch.tunnel.hostname = params.hostname.trim();
    if (params && typeof params.publicUrl === 'string') patch.tunnel.publicUrl = params.publicUrl.trim();
    if (params && typeof params.tunnelId === 'string') patch.tunnel.tunnelId = params.tunnelId.trim();
    if (params && typeof params.credentialsFile === 'string') patch.tunnel.credentialsFile = params.credentialsFile.trim();
    if (params && typeof params.autoStart === 'boolean') patch.tunnel.autoStart = params.autoStart;
    patch.tunnel.tokenConfigured = Boolean(state.tunnelToken);
    saveConfig(patch);
    if (['mode','hostname','publicUrl','tunnelId','credentialsFile'].some(key => params[key] !== undefined)) stopTunnel();
    return { configured: true, tokenConfigured: Boolean(state.tunnelToken), tunnel: state.config.tunnel };
  },
  'roots/pending': async () => ({ pending: state.pendingRoots, allowedRoots: state.config.allowedRoots }),
  'roots/approve': async (params) => {
    const entry = state.pendingRoots.find((item) => item.id === params.id);
    if (!entry) return { ok: false, error: 'PENDING_NOT_FOUND' };
    let target = entry.path;
    try {
      if (!fs.statSync(target).isDirectory()) target = path.dirname(target);
    } catch {
      return { ok: false, error: 'PATH_UNREACHABLE' };
    }
    const allowed = Array.from(new Set(state.config.allowedRoots.concat([target])));
    saveConfig({ allowedRoots: allowed });
    state.pendingRoots = state.pendingRoots.filter((item) => item.id !== params.id);
    return { ok: true, added: target, allowedRoots: allowed };
  },
  'roots/dismiss': async (params) => {
    state.pendingRoots = state.pendingRoots.filter((item) => item.id !== params.id);
    return { ok: true, pending: state.pendingRoots };
  },
  'projects/list': async () => {
    const payload = await hostCall('cindy_helper', 'list_projects', {});
    const projects = Array.isArray(payload && payload.projects) ? payload.projects : [];
    const allowed = state.config.allowedRoots.map(realpathOrSelf);
    return {
      projects: projects.map((project) => ({
        path: project.project_path || project.path,
        name: project.project_name || project.name || project.directory_name,
        hidden: Boolean(project.hidden),
        allowed: allowed.some((root) => isInside(realpathOrSelf(project.project_path || project.path || ''), root)),
      })),
      projects_root: (payload && payload.projects_root) || null,
    };
  },
  'projects/allow': async (params) => {
    const target = params.path ? realpathOrSelf(String(params.path)) : '';
    if (!target) return { ok: false, error: 'PATH_REQUIRED' };
    const allowed = Array.from(new Set(state.config.allowedRoots.concat([target])));
    saveConfig({ allowedRoots: allowed });
    return { ok: true, added: target, allowedRoots: allowed };
  },
  'roots/revoke': async (params) => {
    const target = params.path ? realpathOrSelf(String(params.path)) : '';
    const allowed = state.config.allowedRoots.filter((item) => realpathOrSelf(item) !== target);
    saveConfig({ allowedRoots: allowed });

    return { ok: true, allowedRoots: allowed };
  },
  'tools/list': async () => ({ tools: TOOL_DEFS }),
  'tools/call': async (params) => callTool(String(params && params.name), (params && params.arguments) || {}),
};

function reply(message) {
  const line = JSON.stringify(message);
  if (Buffer.byteLength(line, 'utf8') > MAX_STDOUT_LINE) {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: message && message.id,
      error: { code: -32000, message: 'RESPONSE_TOO_LARGE' },
    }) + '\n');
    return;
  }
  process.stdout.write(line + '\n');
}

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  if (!line.trim()) return;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }
  const handler = methods[request.method];
  if (request.method === 'cindy/host-response') {
    const outcome = settleHostRequest(request.params || {});
    reply({ jsonrpc: '2.0', id: request.id, result: outcome });
    return;
  }
  if (!handler) {
    reply({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } });
    return;
  }
  Promise.resolve()
    .then(() => handler(request.params || {}, request))
    .then((result) => reply({ jsonrpc: '2.0', id: request.id, result }))
    .catch((error) => reply({
      jsonrpc: '2.0',
      id: request.id,
      error: { code: -32000, message: String((error && error.message) || error) },
    }));
});

function shutdown(code) {
  stopTunnel();
  process.exit(code);
}
process.once('SIGTERM', () => shutdown(0));
process.once('SIGINT', () => shutdown(0));
process.stdin.once('end', () => shutdown(0));
process.once('exit', stopTunnel);
