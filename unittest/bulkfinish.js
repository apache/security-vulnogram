// Tests for what happens after records are marked as emailed: the bulk page's
// READY saves and send (cveBulkFinish, sendBulkEmails) and the per-record
// email button (cveTabSend), all in custom/cve5/script.js.
const assert = require('node:assert').strict
document = { addEventListener: function () {} }
window = {}
csrfToken = 'token'
const s = require('../custom/cve5/script.js')

const rec = (id, state) => ({ cveMetadata: { cveId: id }, CNA_private: { state: state, emailed: 'yes' } })

// A browser's fetch: an expired session redirects to the login page, which
// answers 200, unless the caller asked for redirect: 'error'.
function expiredSessionFetch(url, opts) {
    if (opts && opts.redirect === 'error') return Promise.reject(new TypeError('Failed to fetch'))
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) })
}

async function main() {
    // A failed READY save is tried again on Retry, and nothing is sent until it succeeds.
    {
        const A = 'X-1', B = 'X-2'
        const records = { [A]: rec(A, 'READY'), [B]: rec(B, 'REVIEW') }
        const status = { [A]: {}, [B]: { review: true } }
        const saved = [], sent = []
        let failSave = true
        const deps = {
            records, status, progress: () => {},
            saveRecord: async (j) => { if (failSave) throw new Error('boom'); saved.push(j) },
            sendEmails: async () => { sent.push(1) }
        }
        let r = await s.cveBulkFinish([A, B], deps)
        assert.equal(r.ok, false)
        assert.equal(r.stage, 'save')
        assert.match(r.message, /No email was sent/)
        assert.match(r.message, /already marked as emailed/)
        assert.equal(sent.length, 0)
        assert.equal(records[B].CNA_private.state, 'REVIEW', 'the loaded record is left as stored')

        failSave = false
        r = await s.cveBulkFinish([A, B], deps)
        assert.equal(r.ok, true)
        assert.equal(saved.length, 1)
        assert.equal(saved[0].cveMetadata.cveId, B)
        assert.equal(saved[0].CNA_private.state, 'READY')
        assert.equal(saved[0].CNA_private.emailed, 'yes')
        assert.equal(sent.length, 1)

        // A second Retry after success does not save again.
        await s.cveBulkFinish([A, B], deps)
        assert.equal(saved.length, 1)
    }

    // A record that was not reloaded stops the batch before anything is sent.
    {
        const sent = []
        const r = await s.cveBulkFinish(['X-3'], {
            records: {}, status: { 'X-3': { review: true } }, progress: () => {},
            saveRecord: async () => {}, sendEmails: async () => { sent.push(1) }
        })
        assert.equal(r.ok, false)
        assert.equal(r.stage, 'save')
        assert.equal(sent.length, 0)
    }

    // A send failure warns that the oss-security email may already be out.
    {
        const r = await s.cveBulkFinish(['X-4'], {
            records: { 'X-4': rec('X-4', 'READY') }, status: { 'X-4': {} }, progress: () => {},
            saveRecord: async () => {}, sendEmails: async () => { throw new Error('Internal Server Error') }
        })
        assert.equal(r.ok, false)
        assert.equal(r.stage, 'send')
        assert.match(r.message, /oss-security email may already have gone out/)
    }

    // An expired session is a failure, not a successful send or mark.
    {
        global.fetch = expiredSessionFetch
        const built = { text: 't', subject: 's', oss: { to: 'o' }, asf: { to: 'a', replyTo: 'r' } }
        await assert.rejects(s.sendBulkEmails(built))
        const m = await s.markEmailed(['X-5'])
        assert.equal(m.ok, false)
    }

    // Per-record button: once marked, the email form is submitted even if the save fails.
    {
        const j = rec('X-6', 'READY'); delete j.CNA_private.emailed
        let submitted = 0
        const r = await s.cveTabSend(j, {
            markEmailed: async () => ({ ok: true, status: 200, json: {} }),
            saveRecord: async () => { throw new Error('owner check') },
            submit: () => { submitted++ }
        })
        assert.equal(submitted, 1)
        assert.equal(j.CNA_private.emailed, 'yes')
        assert.match(r.note, /not saved/)
    }
    {
        let submitted = 0
        const r = await s.cveTabSend(rec('X-7', 'READY'), {
            markEmailed: async () => ({ ok: false, status: 409, json: {} }),
            saveRecord: async () => {}, submit: () => { submitted++ }
        })
        assert.equal(submitted, 0)
        assert.equal(r.note, 'These emails were already sent')
        assert.equal(r.enable, false)
    }
    {
        let submitted = 0
        const r = await s.cveTabSend(rec('X-8', 'READY'), {
            markEmailed: async () => ({ ok: false, status: 0, json: { message: 'offline' } }),
            saveRecord: async () => {}, submit: () => { submitted++ }
        })
        assert.equal(submitted, 0)
        assert.equal(r.note, 'Could not send: offline')
        assert.equal(r.enable, true)
    }

    console.log('bulkfinish: all tests passed')
}

main().catch((e) => { console.error(e); process.exit(1) })
