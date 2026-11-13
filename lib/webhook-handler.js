const { createHash } = require('node:crypto');
const { validateWebhookRequest } = require('./webhook-intake');
const { getCompatibility } = require('./compatibility');

function createWebhookHandler({
  webhookSecret, receiptStore, processWebhook, receiptsEnabled = getCompatibility().receipts, requireDeliveryReceipt = false
}) {
  return async (req, res) => {
    res.type('text/plain').set('X-Content-Type-Options', 'nosniff');
    const validation = validateWebhookRequest(req, webhookSecret);
    if (!validation.ok) return res.status(validation.statusCode).send(validation.error);
    if (requireDeliveryReceipt && (!receiptsEnabled || !receiptStore)) {
      return res.status(503).send('Delivery receipts unavailable');
    }
    const headerId = receiptsEnabled ? req.headers['x-mailbridge-delivery-id'] : undefined;
    if (headerId !== undefined && (typeof headerId !== 'string' || !headerId.trim() || headerId.length > 512)) {
      return res.status(400).send('Invalid delivery identity');
    }
    if (requireDeliveryReceipt && (!headerId || !validation.payload.encryptedPayload)) {
      return res.status(400).send('Recovery requires an encrypted payload and delivery identity');
    }
    try {
      const fingerprint = receiptsEnabled ? createHash('sha256').update(JSON.stringify(req.body)).digest('hex') : undefined;
      // Keep ciphertext identity stable across old/new Workers during deployment.
      // An outer object receipt also prevents reusing an object ID for different mail.
      // A failed/ object (MAILBRIDGE_KEEP_FAILED) is only handed off again when an operator replays it
      // after fixing the cause: forget its earlier rejection so it is processed again. A completed
      // delivery is never forgotten, so this can't deliver twice.
      if (receiptsEnabled && headerId?.startsWith('failed/')) {
        await receiptStore.forgetRejection(`object:${headerId}`, fingerprint);
        if (validation.payload.encryptedPayload) await receiptStore.forgetRejection(`encrypted:${fingerprint}`, fingerprint);
      }
      const deliver = () => processWebhook(req, validation);
      const deliverOnce = receiptsEnabled && validation.payload.encryptedPayload
        ? () => receiptStore.processOnce({ deliveryId: `encrypted:${fingerprint}`, fingerprint }, deliver)
        : deliver;
      const result = headerId
        ? await receiptStore.processOnce({ deliveryId: `object:${headerId}`, fingerprint }, deliverOnce)
        : await deliverOnce();
      if (requireDeliveryReceipt) res.set('X-Mailbridge-Delivery-Receipts', 'active');
      return res.status(result.statusCode).send(result.body);
    } catch {
      console.error('[Webhook] Processing failed; delivery will be retried');
      return res.status(503).send('Mail processing temporarily unavailable');
    }
  };
}

module.exports = { createWebhookHandler };
