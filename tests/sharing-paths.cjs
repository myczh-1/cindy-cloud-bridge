// 目录共享在不同路径写法下都应生效：Windows 上 Cindy 常给出 C:/a/b（正斜杠）形式的项目目录。
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'bridge-paths-'));
process.env.HOME=dir; process.env.USERPROFILE=dir;
const root=path.join(fs.realpathSync(dir),'sample');
fs.mkdirSync(root);
const toSlash=(value)=>value.split(path.sep).join('/');
const forward=toSlash(root), outside=toSlash(dir);
const sessions=[{id:'one',workingDir:forward},{id:'later',workingDir:forward},{id:'outside',workingDir:outside}];
const sandbox={root:forward,Buffer,require,console,process,setTimeout,clearTimeout,cindy:{host:{call:async(_,tool,p)=>{
 if(tool==='list_sessions')return {sessions:sessions.filter(s=>!p.workdir||s.workingDir.toLowerCase()===String(p.workdir).toLowerCase())};
 if(tool==='get_chat_history')return {messages:[],nextCursor:null};
 throw Error(tool)
}}}};
const code=fs.readFileSync('plugin/node/worker.cjs','utf8').split('const server = createServer();')[0];
vm.runInNewContext(code+'\nthis.api={setSharing,callTool,loadConfig,isRealLocalDir};',sandbox);
const {setSharing,callTool,loadConfig,isRealLocalDir}=sandbox.api;
let checks=0;
async function call(n,a={},err){
 const result=await callTool(n,a);
 const parsed=JSON.parse(result.content[0].text);
 assert.equal(parsed.error,err,JSON.stringify(parsed).slice(0,200));
 checks++; return parsed
}
(async()=>{
 assert.equal(isRealLocalDir(forward),true,'正斜杠项目目录可用');
 assert.equal(isRealLocalDir(root),true,'系统分隔符项目目录可用');
 assert.equal(isRealLocalDir(forward.replace(/^[A-Za-z]:/,m=>m.toLowerCase())),true,'盘符大小写不影响');
 assert.equal(isRealLocalDir(path.join(root,'missing')),false,'不存在的目录仍拒绝');
 await setSharing({scope:'project',dir:forward,mode:'execute'});
 assert.equal(loadConfig().shares.filter(s=>!s.id).length,1);
 const listed=await call('list_sessions');
 const one=listed.sessions.find(s=>s.session_id==='one');
 assert.equal(one.mode,'execute');
 assert.equal(one.writable,true);
 assert.equal(one.origin,'project');
 assert.equal(listed.sessions.some(s=>s.session_id==='outside'),false);
 // 同一目录换一种写法（系统分隔符 / 反斜杠）仍应视为同一个项目授权
 const project=toSlash(loadConfig().shares.find(s=>!s.id).dir);
 assert.equal(project,forward);
 // 会话级共享同样接受正斜杠工作目录
 await setSharing({sessionId:'one',mode:'discuss'});
 assert.equal(loadConfig().shares.find(s=>s.id==='one').mode,'discuss');
 await setSharing({scope:'project',dir:forward,mode:'off'});
 await setSharing({sessionId:'one',mode:'off'});
 assert.equal(loadConfig().shares.filter(s=>s.mode!=='off').length,0);
 console.log('passed',checks);
})().finally(()=>fs.rmSync(dir,{recursive:true,force:true}));
