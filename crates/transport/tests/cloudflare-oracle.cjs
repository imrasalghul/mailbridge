// Generate synthetic MIME inputs and the payloads produced by the repository's Node runtime.
const { createCloudflareDelivery } = require('../../../lib/cloudflare-delivery');
const envelope = ['Visible@example.com', 'copy@example.com', 'hidden@example.com'];
const crlf = lines => lines.join('\r\n');
const alternatives = crlf([
  'Content-Type: multipart/alternative; boundary="A"', '', '--A', 'Content-Type: text/plain; charset=iso-8859-1',
  'Content-Transfer-Encoding: quoted-printable', '', 'R=E9sum=E9', '--A', 'Content-Type: text/html; charset=utf-8',
  '', '<p>Résumé</p>', '--A--', ''
]);
const examples = [
  ['empty', ''],
  ['headerless', 'some text without headers'],
  ['malformed', 'Subject: Bad\r\n: Broken header\r\nContent-Type: multipart/mixed; boundary=unused\r\n\r\narbitrary text'],
  ['plain', 'From: sender@example.com\r\nTo: visible@example.com\r\nSubject: hi\r\n\r\na\r\nb\r\n'],
  ['duplicate-subject', crlf(['Subject: =?UTF-8?Q?Caf=C3=A9?=', 'Subject: Last', '', 'body'])],
  ['empty-first-subject', crlf(['Subject:', 'Subject: Selected', 'Subject: Later', '', 'body'])],
  ['empty-subjects', crlf(['Subject:', 'Subject: ', '', 'body'])],
  ...[
    ['split-utf8', 'application/octet-stream', "attachment; filename=ascii.txt; filename*0*=UTF-8'en'Caf%C3;\r\n filename*1*=%A9.pdf"],
    ['split-shift-jis', 'application/pdf', "attachment; filename*1*=%7B.pdf; filename*0*=Shift_JIS''%93%FA%96"],
    ['utf16le-filename-bom', 'application/pdf', "attachment; filename*=UTF-16LE''%FF%FEA%00.%00p%00d%00f%00"],
    ['utf16be-filename-bom', 'application/pdf', "attachment; filename*=UTF-16BE''%FE%FF%00A%00.%00p%00d%00f"],
    ['utf8-filename-bom', 'application/pdf', "attachment; filename*=UTF-8''%EF%BB%BFA.pdf"],
    ['split-cp1252', "application/octet-stream; name*0*=windows-1252''%80%20;\r\n name*1=report.pdf", 'attachment'],
    ['quoted-parameters', 'application/pdf', 'attachment; description="a; filename*1*=decoy"; filename*0*="utf-8\'\'Caf%C3"; filename*1*="%A9;copy.pdf"'],
    ['literal-encoded-word', 'application/pdf', "attachment; filename*0*=utf-8''%3D%3FUTF-8%3FQ%3F; filename*1*=name%3F%3D.pdf"],
    ['split-encoded-word', 'application/pdf', 'attachment; filename*0="=?UTF-8?Q?caf=C3"; filename*1="=A9.pdf?="'],
    ['disposition-before-type-name', "application/octet-stream; name*0*=utf-8''ignore; name*1*=.txt", "attachment; filename*0*=iso-8859-1''Caf%E; filename*1*=9.pdf"],
    ['extended-literal-percent', 'application/pdf', "attachment; filename*=utf-8''literal%25%A0bad%zz.pdf"],
    ['plain-encoded-filename', 'application/pdf', 'attachment; filename="=?UTF-8?Q?Caf=C3=A9.pdf?="'],
  ].map(([name, type, disposition]) => [name, crlf(['Content-Type: multipart/mixed; boundary=m', '', '--m', 'Content-Type: text/plain', '', 'body', '--m', 'Content-Type: ' + type, 'Content-Disposition: ' + disposition, 'Content-Transfer-Encoding: base64', '', 'AP8B', '--m--', ''])]),
  ['addresses', crlf(['To: Partners: "Visible, A" <visible@example.com>;', 'Cc: "Folded name"', ' <copy@example.com>', 'From: =?UTF-8?Q?Jos=C3=A9?= <sender@example.com>', 'Reply-To: "Reply, Desk" <reply@example.com>', 'X-Trail: aa', '  bb', '', 'message'])],
  ['encoded', crlf(['Subject: =?UTF-8?Q?M=C3=BCnchen?= =?UTF-8?Q?_Gr=C3=BC=C3=9Fe?=', 'Content-Type: text/plain; charset=windows-1252','Content-Transfer-Encoding: quoted-printable','','R=E9sum=E9 =80'])],
  ['related', crlf(['Content-Type: multipart/related; boundary=x','','--x','Content-Type: text/html','','<p>Hello <b>there</b></p><img src="cid:logo"><img src="data:image/jpeg;base64,AQ==">','--x','Content-Type: image/png','Content-ID: <logo>','Content-Disposition: inline; filename=logo.png','Content-Transfer-Encoding: base64','','AQID','--x--',''])],
  ['html', crlf(['Content-type: text/html','','<h1>Header</h1><p>Hello <b>there</b></p><p><a href="https://example.com">contact</a><br><img src="cid:logo" alt="Logo"></p>'])],
  ['nested', crlf(['Content-Type: multipart/mixed; boundary=M','','--M',alternatives,'--M','Content-Type: application/pdf','Content-Disposition: attachment; filename="doc.pdf"','Content-Transfer-Encoding: base64','','AP8B','--M--',''])],
  ['mixed', crlf(['Content-Type: multipart/mixed; boundary=M','','--M','Content-Type: text/plain','','hello & <body>','--M','Content-Type: text/html','','<p>html</p>','--M--',''])],
  ['headers', crlf(['To: visible@example.com','Cc: copy@example.com','X-Trail: one','X-Trail: two','X-Test: =?UTF-8?B?8J+SlQ==?=','X-Priority: 1','In-Reply-To: parent@example.com','References: a@example.com','  <b@example.com>','References: c@example.com','','thread'])],
  ['blind-retry', crlf(['To: visible@example.com','Cc: copy@example.com','','only blind recipient should remain']), ['hidden@example.com']],
  ['attachment-charset', crlf(['Content-Type: multipart/mixed; boundary=x','','--x','Content-Type: text/plain','','body','--x','Content-Type: text/plain; charset=iso-8859-1','Content-Disposition: attachment; filename=iso.txt','Content-Transfer-Encoding: quoted-printable','','R=E9sum=E9','--x--',''])],
  ['sniff-filename', crlf(['Content-Type: application/octet-stream','Content-Disposition: attachment; filename=image.jpg','Content-Transfer-Encoding: base64','','AP8B'])],
  ['forwarded', crlf(['Content-Type: multipart/mixed; boundary=x','','--x','Content-Type: text/plain','','forward','--x','Content-Type: message/rfc822','Content-Disposition: attachment; filename=forward.eml','','From: a@example.com','Subject: Inner','','nested body','--x--',''])],
  ['duplicate-to', crlf(['To: visible@example.com','To: copy@example.com','','duplicate'])],
  ['idn-addresses', crlf(['From: Sales <office@xn--bcher-kva.example>', 'To: to@xn--bcher-kva.example', 'Cc: cc@xn--bcher-kva.example', 'Reply-To: reply@xn--bcher-kva.example', '', 'International addresses']), ['to@bücher.example', 'cc@bücher.example']],
  ['from-group', crlf(['From: Group: delegate@example.com;', 'Reply-To: Group: reply@example.com;', '', 'Group sender'])],
  ['forward-with-encoding', crlf(['Content-Type: multipart/mixed; boundary=x','','--x','Content-Type: text/plain','','Forwarded mail','--x','Content-Type: message/rfc822','Content-Transfer-Encoding: base64','Content-Disposition: attachment; filename=forwarded.eml','',Buffer.from(crlf(['Subject: Nested', 'From: sender@example.com', '', 'Body', ''])).toString('base64'),'--x--',''])],
  ['implicit-text-part', crlf(['Content-Type: multipart/mixed; boundary=x','','--x','','First part with no explicit content type','--x','Content-Type: text/plain','','Last text part','--x--',''])],
  ['forward-digest', crlf(['Content-Type: multipart/digest; boundary=x','','--x','','From: sender@example.com','Subject: Nested','','First digest message.','--x--',''])],
  ['flowed-text', crlf(['Content-Type: text/plain; charset=UTF-8; format=flowed', '', 'Long line that flows ', 'through a soft break.', '> A quoted line ', '> continues.', ' From the desk', '-- ', 'Signature', ''])],
  ['flowed-delsp', crlf(['Content-Type: text/plain; charset=UTF-8; format=flowed; delsp=yes', 'Content-Transfer-Encoding: quoted-printable', '', 'A long hyphen-=20', 'ated word ends here.', '-- ', 'Signature', ''])],
  ['calendar', crlf(['Content-Type: multipart/alternative; boundary=x','','--x','Content-Type: text/plain','','Meeting invitation','--x','Content-Type: text/calendar; method=REQUEST; charset=UTF-8','','BEGIN:VCALENDAR','SUMMARY:Meeting','END:VCALENDAR','--x--',''])],
  ['delivery-report', crlf(['Content-Type: multipart/report; report-type=delivery-status; boundary=x','','--x','Content-Type: text/plain','','Delivery failure','--x','Content-Type: message/delivery-status','','Reporting-MTA: dns; example.com','','Final-Recipient: rfc822; recipient@example.net','Action: failed','Status: 5.1.1','--x--',''])],
  ['nested-html-only', crlf(['Content-Type: multipart/mixed; boundary=x','','--x','Content-Type: multipart/alternative; boundary=y','','--y','Content-Type: text/html','','<p>HTML only</p>','--y--','','--x--',''])],
  ['mixed-case-mime', crlf(['Content-Type: MULTIPART/MIXED; boundary=x','','--x','Content-Type: TEXT/PLAIN','','A plaintext body','--x','Content-Type: TEXT/HTML','','<p>An HTML body</p>','--x','Content-Type: APPLICATION/PDF','Content-Disposition: ATTACHMENT; filename=doc.pdf','Content-Transfer-Encoding: BASE64','','AP8B','--x--',''])],
  ['blank-header', crlf(['To: <visible@example.com>', '', '', '', 'last'])],
  ...[
    ['blockquote','<h1>Alert</h1><blockquote><p>first</p><p>second</p></blockquote><p>done</p>'],
    ['html-list','<p>Hello</p><ol start=2><li>A</li><li>B</li></ol><ul><li>One<ul><li>nested</li></ul></li></ul>'],
    ['html-table','<table><tr><td>Hello</td><td>world</td></tr><tr><td>A</td><td>B</td></tr></table>'],
    ['html-links','<p><a href="mailto:foo@example.com">Mail us</a> <a href="#foo">Jump</a> <img src="data:image/png;base64,AQ==" alt="logo"></p>'],
    ['html-pre','<p>a &nbsp; b ü 🐱</p><pre>  a\n b  </pre>'],
    ['empty-anchor','<a href="https://example.com">a</a>/<a href="https://example.net"></a>'],
    ['empty-block','<p>A</p><div> </div><p>B</p>']
  ].map(([name,html])=>[name,crlf(['Content-Type: text/html; charset=utf-8','',html])]),
  ['html-depth-limit',crlf(['Content-Type: text/html','','<span>'.repeat(1001)+'text'+'</span>'.repeat(1001)])],
  ['mixed-unicode',crlf(['Content-Type: multipart/mixed; boundary=M','','--M','Content-Type:text/plain; charset=utf-8','','Résumé Å ø © ü ` < > 🐱 ≂̸ =⃥','--M','Content-Type:text/html','','<p>body</p>','--M--',''])],
  ['missing-boundary', crlf(['MIME-Version: 1.0','Content-Type: multipart/alternative','','unparsed text'])],
];
(async () => {
  const corpus = [];
  for (const [name, raw, to = envelope] of examples) {
    let payload;
    const deliver = createCloudflareDelivery({
      workerUrl:'https://unused.invalid', webhookSecret:'fixture-only', injectHeaders:false,
      httpClient:{ async post(_url, data) { payload=data; return { status:200,data:{} }; } }
    });
    await deliver('fallback@example.com', to, Buffer.from(raw));
    corpus.push({name,raw,to,payload});
  }
  process.stdout.write(JSON.stringify(corpus));
})().catch(e=>{ console.error(e); process.exitCode=1; });
