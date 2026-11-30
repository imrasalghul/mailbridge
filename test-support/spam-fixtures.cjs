// Fixed timestamp is discarded by Rust comparison; JS also supplies the expected octets.
const { applySpamSubjectTag, prependHeadersToRaw } = require('../lib/spam-pipeline');
const cases = [];
for (const tag of ['[SPAM]', 'Junk', '迷惑', '$$']) {
  for (const raw of [
    'From: a@example.test\nSubject: One\n\nbody\n',
    'Subject: \r\n\tcontinued\r\n\r\nbody',
    'Subject: first\r\nSubject: ' + tag + ' second\r\n\r\nbody',
    'Subject: ' + tag + 'now\r\n\r\na',
    'X: field\n\nSubject: line in body',
    'X: single header\r', 'X: one\nX: two\r', '\r\n\r\nbody', 'one',
  ]) {
    for (const binary of [true, false]) {
      const value = binary ? Buffer.concat([Buffer.from(raw),Buffer.from([0x80, 0xff])]) : raw;
      const tagged = applySpamSubjectTag(value, true, tag);
      const expected = Buffer.from(prependHeadersToRaw(tagged, ''));
      cases.push({tag, binary, raw:Buffer.from(value).toString('base64'), expected:expected.toString('base64')});
    }
  }
}
process.stdout.write(JSON.stringify(cases));
