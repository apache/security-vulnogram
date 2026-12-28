// Tests for the announcement email builder in custom/cve5/script.js, shared
// by the per-CVE "OSS/ASF Emails" tab and the bulk email page.
const assert = require('node:assert').strict
document = { addEventListener: function () {} }
window = {}
const s = require('../custom/cve5/script.js')
global.titleNamesProduct = s.titleNamesProduct
global.getProductListNoVendor = s.getProductListNoVendor

const records = require('./fixtures/cveemail-records.json')
const expected = require('./fixtures/cveemail-expected.json')
const url = 'https://foo.apache.org/'
const copy = (o) => JSON.parse(JSON.stringify(o))

// The per-CVE email is unchanged by the move out of edit.pug.
records.forEach((j, i) => {
    assert.equal(j.cveMetadata.cveId + ': ' + s.cveEmailSubjectPart(copy(j)), expected[i].subject)
    assert.equal(s.cveEmailBody(copy(j), url), expected[i].text)
})

// A batch of one is the per-CVE email.
{
    const one = s.cveBulkEmail([copy(records[0])], { projecturl: url, userslists: ['users@foo.apache.org'] })
    assert.equal(one.subject, expected[0].subject)
    assert.equal(one.text, expected[0].text)
}

// Two CVEs: one subject, a header, then one section per CVE ordered by ID.
const two = s.cveBulkEmail(copy(records), { projecturl: url, userslists: ['', ''] })
assert.equal(two.subject, 'Apache Foo: 2 vulnerabilities fixed (CVE-2000-0001, CVE-2000-0002)')
const sep = '='.repeat(72)
const header = 'CVE-2000-0001: Apache Foo: path traversal in uploads\n' +
    'CVE-2000-0002: Apache Foo: HTTP/2 denial of service\n'
assert(two.text.startsWith(header), two.text.slice(0, 200))
const first = two.text.indexOf(sep + '\nCVE-2000-0001: Apache Foo: path traversal in uploads\n\n' + expected[1].text)
const second = two.text.indexOf(sep + '\nCVE-2000-0002: Apache Foo: HTTP/2 denial of service\n\n' + expected[0].text)
assert(first > 0 && second > first, two.text)
// A title that already names the product does not get it twice.
assert(!two.text.includes('Apache Foo: Apache Foo'))

// A long subject drops the CVE IDs.
{
    const many = []
    for (let i = 1; i <= 15; i++) {
        const r = copy(records[1])
        r.cveMetadata.cveId = 'CVE-2000-' + String(1000 + i)
        many.push(r)
    }
    assert.equal(s.cveBulkEmail(many, { projecturl: url, userslists: [] }).subject,
        'Apache Foo: 15 vulnerabilities fixed')
}

// Several products are listed like getProductListNoVendor lists them.
{
    const rs = copy(records)
    rs[0].containers.cna.affected = [{ product: 'Apache Foo Client', versions: [] }]
    assert.equal(s.cveBulkEmail(rs, { projecturl: url, userslists: [] }).subject,
        'Apache Foo, Apache Foo Client: 2 vulnerabilities fixed (CVE-2000-0001, CVE-2000-0002)')
}

// Recipients.
assert.equal(two.oss.to, 'oss-security@lists.openwall.com')
assert.equal(two.asf.to, 'announce@apache.org')
assert.equal(two.asf.bcc, 'security@apache.org')
assert.equal(two.asf.replyTo, '')
{
    const r = s.cveBulkEmail(copy(records), { projecturl: url,
        userslists: ['b@foo.apache.org, a@foo.apache.org', 'a@foo.apache.org'] })
    // CVE-2000-0001 (second record, list "a@") is the lowest ID, so its list comes first.
    assert.equal(r.asf.to, 'announce@apache.org, a@foo.apache.org, b@foo.apache.org')
    assert.equal(r.asf.replyTo, 'a@foo.apache.org')
    assert.equal(r.oss.replyTo, 'a@foo.apache.org')
    assert.equal(r.listsDiffer, true)
    assert.equal(two.listsDiffer, false)
}

// markEmailed posts the IDs with the CSRF token and reports the answer.
async function markEmailedTests () {
    const calls = []
    global.csrfToken = 'tok'
    global.fetch = async (url, opts) => {
        calls.push({ url, opts })
        return { ok: false, status: 409, json: async () => ({ results: [{ id: 'CVE-2000-0001', reason: 'already emailed' }] }) }
    }
    const r = await s.markEmailed(['CVE-2000-0001'])
    assert.equal(calls[0].url, '/markemailed')
    assert.equal(calls[0].opts.method, 'POST')
    assert.equal(calls[0].opts.headers['CSRF-Token'], 'tok')
    assert.deepEqual(JSON.parse(calls[0].opts.body), { ids: ['CVE-2000-0001'] })
    assert.deepEqual(r, { ok: false, status: 409, json: { results: [{ id: 'CVE-2000-0001', reason: 'already emailed' }] } })
    global.fetch = async () => { throw new Error('offline') }
    const e = await s.markEmailed(['CVE-2000-0001'])
    assert.equal(e.ok, false)
    assert.equal(e.status, 0)
    assert.equal(e.json.message, 'offline')
}

markEmailedTests().then(() => console.log('cveemail: all tests passed'),
    (e) => { console.error(e); process.exit(1) })
