const assert = require('node:assert').strict
const sut = require('../custom/cve5/script.js')

// The message id from nodemailer includes angle brackets; ponymail expects
// them percent-encoded, with the @ left alone.
assert.equal(
    sut.vendorAdvisoryThreadUrl('<abc-123@apache.org>'),
    'https://lists.apache.org/thread/%3Cabc-123@apache.org%3E'
)

// Anything that is not a message id is ignored.
assert.equal(sut.vendorAdvisoryThreadUrl('(not live, no message id)'), '')
assert.equal(sut.vendorAdvisoryThreadUrl(''), '')
assert.equal(sut.vendorAdvisoryThreadUrl(null), '')

// The thread is added once, with the vendor-advisory tag.
const doc = { containers: { cna: {} } }
assert.equal(sut.addVendorAdvisoryReference(doc, 'https://lists.apache.org/thread/x'), true)
assert.deepEqual(doc.containers.cna.references, [{
    url: 'https://lists.apache.org/thread/x',
    tags: ['vendor-advisory']
}])

// A second send does not add it again.
assert.equal(sut.addVendorAdvisoryReference(doc, 'https://lists.apache.org/thread/y'), false)
assert.equal(doc.containers.cna.references.length, 1)

// An existing vendor advisory reference is left alone.
const existing = {
    containers: {
        cna: {
            references: [{ url: 'https://example.apache.org/advisory', tags: ['vendor-advisory'] }]
        }
    }
}
assert.equal(sut.addVendorAdvisoryReference(existing, 'https://lists.apache.org/thread/x'), false)
assert.equal(existing.containers.cna.references.length, 1)

// A reference without tags is not a vendor advisory reference.
const untagged = {
    containers: {
        cna: {
            references: [{ url: 'https://example.apache.org/advisory' }]
        }
    }
}
assert.equal(sut.addVendorAdvisoryReference(untagged, 'https://lists.apache.org/thread/x'), true)
assert.equal(untagged.containers.cna.references.length, 2)

// A document without a CNA container cannot be changed.
assert.equal(sut.addVendorAdvisoryReference({}, 'https://lists.apache.org/thread/x'), false)
