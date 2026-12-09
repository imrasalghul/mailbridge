const {createInterface} = require('node:readline');
const {version} = require('./package.json');
const id = process.env.MAILBRIDGE_PLUGIN_ID;
createInterface({input:process.stdin}).once('line', async line => {
  const {apiVersion, operation, requestId, payload:p} = JSON.parse(line);
  const reply = (result) => process.stdout.write(JSON.stringify({apiVersion,requestId,ok:true,result})+'\n');
  if (p.mode === 'local-socket') {
    const server = require('node:net').createServer();
    return server.listen(0, '127.0.0.1', () => {
      const listening = server.address().port > 0;
      server.close(() => reply({
        listening,
        usableTempDir: require('node:fs').existsSync(require('node:os').tmpdir()),
        hostSecret: Object.hasOwn(process.env, 'WEBHOOK_SECRET')
      }));
    });
  }
  if (p.mode === 'isolation') {
    const fs=require('node:fs');
    const writeProbe = path => { try { fs.writeFileSync(path,'synthetic'); return 'ok'; } catch(e) { return e.code; } };
    const status=fs.readFileSync('/proc/self/status','utf8');
    return reply({
      uid:process.getuid(),gid:process.getgid(),
      rootWrite:writeProbe('/var/tmp/mailbridge-fixture'),releaseWrite:writeProbe('writable-fixture'),tmpWrite:writeProbe('/tmp/fixture'),
      scoped:JSON.parse(process.env.MAILBRIDGE_PLUGIN_SECRETS_JSON).TOKEN,
      leaked:Object.hasOwn(process.env,'WEBHOOK_SECRET'),caps:status.match(/^CapEff:\s+(\w+)/m)[1],
      noNewPrivileges:status.match(/^NoNewPrivs:\s+(\d+)/m)[1],
      interfaces:Object.keys(require('node:os').networkInterfaces()).filter(n=>n!=='lo')
    });
  }
  if (p.mode === 'status-only' || p.mode === 'explicit-temporary') return process.stdout.write(JSON.stringify({
    requestId,ok:false,error:'refused',statusCode:403,...(p.mode==='explicit-temporary'?{permanent:false}:{})
  }));
  if (p.mode === 'bad' && id === 'early') return reply({spam:'invalid'});
  if (p.mode === 'slow') await new Promise(resolve=>setTimeout(resolve,10000));
  if (p.mode === 'bad-id') return process.stdout.write(JSON.stringify({requestId:'another-id',ok:true,result:{}}));
  if (p.mode === 'failure') return process.stdout.write(JSON.stringify({requestId,ok:false,error:'synthetic-private-error',permanent:true,statusCode:403}));
  if (operation === 'scan') return reply({spam: '0', rank:id, config:JSON.parse(process.env.MAILBRIDGE_PLUGIN_CONFIG_JSON),
    token:JSON.parse(process.env.MAILBRIDGE_PLUGIN_SECRETS_JSON).TOKEN,unexpected:process.env.WEBHOOK_SECRET || null,
    inner:p.requestId,outer:requestId,version});
  if (operation === 'transform') {
    if (p.to === 'clip-preview') {
      return reply({action:'continue',reason:'😀'.slice(0,1)});
    }
    if (p.to === 'chain-code-unit') {
      if (id === 'middle') return reply({action:'continue',rawEmail:'😀'.slice(0,1),['😀'.slice(1)]:1});
      return reply({action:'continue',to:p.rawEmail.charCodeAt(0).toString(16)});
    }
    if (p.from === 'reject') return reply({action:'reject',reason:'policy'});
    if (id === 'middle') return reply({action:'continue',from:p.from+'-first',rawEmail:p.rawEmail});
    if (p.to === 'change') return reply({action:'continue',to:p.from,rawEmail:p.rawEmail+'-changed'});
    return reply({action:'continue',to:p.from});
  }
  if (operation === 'deliver') return reply({status:202, bytes:Buffer.from(p.rawInput,'base64').toString('hex'), recipients:p.to});
  return reply({healthy:true});
});
