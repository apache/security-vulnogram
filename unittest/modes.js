process.env.NODE_ENV = 'production';
process.env.CVE_API_URL = 'https://cveawg-test.mitre.org/api';
process.env.VULNOGRAM_SEND_EMAIL = 'false';

const assert = require('node:assert').strict;
const conf = require('../config/conf.js');

// The test instance runs in production mode against the test environment,
// with allocation live and notification email off.
assert.equal(conf.cveapiurl, 'https://cveawg-test.mitre.org/api');
assert.equal(conf.cveapiportaltype, 'test');
assert.equal(conf.cveapiliveservice, true);
assert.equal(conf.sendemails, false);

console.log('modes: all tests passed');
