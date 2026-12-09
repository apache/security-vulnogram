const assert = require('node:assert').strict;
const conf = require('../config/conf.js');
const sendemails = require('../customRoutes/sendemails.js');

// Default: any logged-in user can send the announcements.
conf.securityteamemails = false;
assert.equal(sendemails.canSendEmails({ pmcs: [] }), true);
assert.equal(sendemails.canSendEmails({ pmcs: ['httpd'] }), true);

// Opt-in: only the security team can send them.
conf.securityteamemails = true;
assert.equal(sendemails.canSendEmails({ pmcs: ['security'] }), true);
assert.equal(sendemails.canSendEmails({ pmcs: ['security', 'httpd'] }), true);
assert.equal(sendemails.canSendEmails({ pmcs: ['httpd'] }), false);
assert.equal(sendemails.canSendEmails({}), false);
assert.equal(sendemails.canSendEmails(null), false);

console.log('emails: all tests passed');
