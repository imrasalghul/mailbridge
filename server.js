// Compatibility entry point for existing source installations.
require('./scripts/native.cjs').main(['start', ...process.argv.slice(2)]);
