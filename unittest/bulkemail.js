// Tests for customRoutes/bulkemail.js: the bulk email page opens only for
// records of one PMC that the user belongs to.
const assert = require('node:assert').strict
const conf = require('../config/conf')
const { checkSelection, scriptJSON } = require('../customRoutes/bulkemail.js')

const docs = {
    'CVE-2000-0001': 'airflow',
    'CVE-2000-0002': 'airflow',
    'CVE-2000-0003': 'tomcat'
}
const Document = {
    async findOne (q) {
        const id = q['body.cveMetadata.cveId']
        return docs[id] ? { body: { cveMetadata: { cveId: id }, CNA_private: { owner: docs[id] } } } : null
    }
}
const airflow = { pmcs: ['airflow'] }
const both = { pmcs: ['airflow', 'tomcat'] }
const admin = { pmcs: [conf.admingroupname] }

async function main () {
    assert.deepEqual(await checkSelection(Document, ['CVE-2000-0001', 'CVE-2000-0002'], airflow),
        { ok: true, pmc: 'airflow', ids: ['CVE-2000-0001', 'CVE-2000-0002'] })
    // Duplicates and blanks are dropped.
    assert.deepEqual((await checkSelection(Document, ['CVE-2000-0002', 'CVE-2000-0002', ''], airflow)).ids,
        ['CVE-2000-0002'])
    // Two PMCs: refused, naming both.
    const mixed = await checkSelection(Document, ['CVE-2000-0001', 'CVE-2000-0003'], both)
    assert.equal(mixed.ok, false)
    assert.match(mixed.message, /airflow/)
    assert.match(mixed.message, /tomcat/)
    // Another PMC's record.
    const other = await checkSelection(Document, ['CVE-2000-0003'], airflow)
    assert.equal(other.ok, false)
    assert.match(other.message, /CVE-2000-0003/)
    assert.equal((await checkSelection(Document, ['CVE-2000-0003'], admin)).ok, true)
    // Unknown record.
    const unknown = await checkSelection(Document, ['CVE-2000-0009'], airflow)
    assert.equal(unknown.ok, false)
    assert.match(unknown.message, /CVE-2000-0009/)
    // Nothing usable.
    for (const bad of [[], [''], ['foo'], ['CVE-2000-0001', '<script>']]) {
        assert.equal((await checkSelection(Document, bad, airflow)).ok, false, JSON.stringify(bad))
    }
    // Values written into an inline script cannot close it.
    const evil = scriptJSON({ pmc: '</script><script>alert(1)</script>', s: '\u2028\u2029&' })
    assert(!evil.includes('<'), evil)
    assert(!evil.includes('\u2028') && !evil.includes('\u2029'), evil)
    assert.deepEqual(JSON.parse(evil), { pmc: '</script><script>alert(1)</script>', s: '\u2028\u2029&' })
    console.log('bulkemail: all tests passed')
}

main().catch((e) => { console.error(e); process.exit(1) })
