// Compare SMTP capabilities and command results to the installed smtp-server version.
const net = require('node:net');
const tls = require('node:tls');
const fs = require('node:fs');
const readline = require('node:readline');
const { once } = require('node:events');
const { createSmtpRelayServer } = require('../../../lib/smtp-relay-server');
const { buildSmtpRelayPolicy } = require('../../../lib/smtp-relay-policy');

async function localGreeting() {
  const { createLocalMailTransport } = require('../../../lib/local-mail-transport');
  let hello;
  const peer = net.createServer(socket=>{
    socket.write('220 oracle\r\n');
    const lines = readline.createInterface({input:socket,crlfDelay:Infinity});
    lines.on('line',line=>{
      if (line.startsWith('EHLO ')) { hello=line; socket.write('250 accepted\r\n'); }
      else socket.end('221 closing\r\n');
    });
  });
  await new Promise(resolve=>peer.listen(0,'127.0.0.1',resolve));
  const client = createLocalMailTransport({env:{LOCAL_MAIL_HOST:'127.0.0.1',
    LOCAL_MAIL_PORT:String(peer.address().port), LOCAL_MAIL_REQUIRE_TLS:'false', MAILBRIDGE_HOSTNAME:'headers-only.example.invalid'}});
  try { await client.verify(); return hello; }
  finally { client.close(); await new Promise(resolve=>peer.close(resolve)); }
}

async function run() {
  const [certPath, keyPath] = process.argv.slice(2);
  const clientGreeting = await localGreeting();
  const server = createSmtpRelayServer({
    maxMessageSizeBytes: 32, socketTimeoutMs:5000, logSmtpRelay() {},
    async sendViaUpstream() {}, async addToQueue() {}, upstreamProvider:'cloudflare',
    policy:buildSmtpRelayPolicy({env:{ SMTP_RELAY_REQUIRE_TLS:'false',
      SMTP_RELAY_TLS_CERT_FILE:certPath, SMTP_RELAY_TLS_KEY_FILE:keyPath }})
  });
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  let socket = net.connect(server.server.address().port,'127.0.0.1');
  let reader = readline.createInterface({input:socket, crlfDelay:Infinity});
  let lines = reader[Symbol.asyncIterator]();
  async function reply(command) {
    if (command) socket.write(command+'\r\n');
    const result = [];
    for (;;) {
      const {value,done} = await lines.next();
      if (done) throw Error('incomplete SMTP response');
      result.push(value);
      if (value[3] !== '-') return result;
    }
  }
  try {
    const greeting = await reply();
    const helo = await reply('HELO example.invalid');
    const caps = async ()=>reply('EHLO example.invalid');
    const clear = await caps();
    let secure;
    if (certPath) {
      await reply('STARTTLS');
      reader.close();
      socket = tls.connect({socket, servername:'mx.example.invalid',ca:fs.readFileSync(certPath)});
      await once(socket, 'secureConnect');
      reader = readline.createInterface({input:socket, crlfDelay:Infinity});
      lines = reader[Symbol.asyncIterator]();
      secure = await caps();
    }
    const commands = [
      'HELP','VRFY','VRFY postmaster','RCPT TO:<dest@example.invalid>','DATA','AUTH PLAIN',
      'MAIL FROM:<> SIZE=33','MAIL FROM:<> SIZE=32 BODY=8BITMIME SMTPUTF8',
      'RCPT TO:<dest@example.invalid> NOTIFY=ANY','RSET',
      'MAIL FROM:<> SIZE=+32','MAIL FROM:<> BODY=BINARYMIME','MAIL FROM:<> RET=INVALID',
      'RSET','MAIL FROM:<> REQUIRETLS','RSET','MAIL FROM:<> BODY','MAIL FROM:<> SIZE=2 SIZE=3',
      'MAIL FROM:<>','RCPT TO:<postmaster>','RCPT TO:<name..test@example.invalid>', 'RSET','QUIT'
    ];
    const codes=[];
    for(const command of commands) codes.push(Number((await reply(command))[0].slice(0,3)));
    process.stdout.write(JSON.stringify({clientGreeting,greeting,helo,clear,secure,commands,codes}));
  } finally { reader.close(); socket.destroy(); await new Promise(resolve=>server.close(resolve)); }
}
run().catch(e=>{console.error(e);process.exitCode=1});
