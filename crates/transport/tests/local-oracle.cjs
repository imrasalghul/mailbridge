// Submit a synthetic middleware envelope through the v1.4.5 local transport.
const { createLocalMailTransport } = require('../../../lib/local-mail-transport');
const [port, from, to] = process.argv.slice(2);
const transport = createLocalMailTransport({ env: {
  LOCAL_MAIL_HOST: '127.0.0.1', LOCAL_MAIL_PORT: port, LOCAL_MAIL_REQUIRE_TLS: 'false'
} });
transport.sendMail({ envelope: { from, to: [to] }, raw: 'Subject: fixture\r\n\r\nbody' })
  .then(() => console.log(250), error => {
    if (!error.responseCode) throw error;
    console.log(error.responseCode);
  })
  .finally(() => transport.close());
