// Tests for customRoutes/markemailed.js: a record is marked as emailed once,
// and a normal save cannot clear the mark.
const assert = require('node:assert').strict
const conf = require('../config/conf')
const asf = require('../custom/asf.js')
const { markEmailed } = require('../customRoutes/markemailed.js')

const ID = 'body.cveMetadata.cveId'
const FLAG = 'body.CNA_private.emailed'

// An in-memory stand-in for the cve5 collection, honouring the two queries
// markEmailed makes.
function fakeDocument(records) {
    const docs = records.map((r) => ({ body: {
        cveMetadata: { cveId: r.id },
        CNA_private: Object.assign({ owner: r.owner }, r.emailed ? { emailed: 'yes' } : {})
    } }))
    const find = (q) => docs.find((d) => d.body.cveMetadata.cveId === q[ID])
    return {
        docs,
        writes: 0,
        flag (id) { return find({ [ID]: id }).body.CNA_private.emailed },
        async findOne (q) { return find(q) || null },
        async findOneAndUpdate (q, update) {
            const d = find(q)
            if (!d) return null
            if (q[FLAG] && q[FLAG].$ne !== undefined && d.body.CNA_private.emailed === q[FLAG].$ne) return null
            this.writes++
            if (update.$set && update.$set[FLAG] !== undefined) d.body.CNA_private.emailed = update.$set[FLAG]
            if (update.$unset && FLAG in update.$unset) delete d.body.CNA_private.emailed
            return d
        }
    }
}

const airflow = { username: 'alice', pmcs: ['airflow'] }
const admin = { username: 'sec', pmcs: [conf.admingroupname] }
const reasons = (r) => Object.fromEntries(r.json.results.map((x) => [x.id, x.reason]))

async function main () {
    // Two unclaimed records of the user's PMC are both marked.
    {
        const D = fakeDocument([{ id: 'CVE-2000-0001', owner: 'airflow' }, { id: 'CVE-2000-0002', owner: 'airflow' }])
        const r = await markEmailed(D, ['CVE-2000-0001', 'CVE-2000-0002'], airflow)
        assert.equal(r.status, 200)
        assert.deepEqual(r.json.marked, ['CVE-2000-0001', 'CVE-2000-0002'])
        assert.equal(D.flag('CVE-2000-0001'), 'yes')
        assert.equal(D.flag('CVE-2000-0002'), 'yes')
        // A second call finds them already marked.
        const again = await markEmailed(D, ['CVE-2000-0001', 'CVE-2000-0002'], airflow)
        assert.equal(again.status, 409)
        assert.deepEqual(reasons(again), { 'CVE-2000-0001': 'already emailed', 'CVE-2000-0002': 'already emailed' })
    }
    // One already marked: refused, and the other one is not left marked.
    {
        const D = fakeDocument([{ id: 'CVE-2000-0001', owner: 'airflow' }, { id: 'CVE-2000-0002', owner: 'airflow', emailed: true }])
        const r = await markEmailed(D, ['CVE-2000-0001', 'CVE-2000-0002'], airflow)
        assert.equal(r.status, 409)
        assert.equal(reasons(r)['CVE-2000-0002'], 'already emailed')
        assert.equal(D.flag('CVE-2000-0001'), undefined)
    }
    // Another PMC's record is refused before anything is written; the security team may.
    {
        const D = fakeDocument([{ id: 'CVE-2000-0001', owner: 'airflow' }, { id: 'CVE-2000-0003', owner: 'tomcat' }])
        const r = await markEmailed(D, ['CVE-2000-0001', 'CVE-2000-0003'], airflow)
        assert.equal(r.status, 409)
        assert.equal(reasons(r)['CVE-2000-0003'], 'not yours')
        assert.equal(D.writes, 0)
        assert.equal(D.flag('CVE-2000-0001'), undefined)
        assert.equal((await markEmailed(D, ['CVE-2000-0003'], admin)).status, 200)
    }
    // Unknown records are named.
    {
        const D = fakeDocument([])
        const r = await markEmailed(D, ['CVE-2000-0009'], airflow)
        assert.equal(r.status, 409)
        assert.equal(reasons(r)['CVE-2000-0009'], 'not found')
    }
    // Duplicates and blanks are dropped; anything else that is not an ID is refused.
    {
        const D = fakeDocument([{ id: 'CVE-2000-0001', owner: 'airflow' }])
        const r = await markEmailed(D, ['CVE-2000-0001', 'CVE-2000-0001', ''], airflow)
        assert.equal(r.status, 200)
        assert.deepEqual(r.json.marked, ['CVE-2000-0001'])
        for (const bad of [['foo'], [], undefined, 'CVE-2000-0001', [{}]]) {
            const D2 = fakeDocument([{ id: 'CVE-2000-0001', owner: 'airflow' }])
            const b = await markEmailed(D2, bad, airflow)
            assert.equal(b.status, 400, JSON.stringify(bad))
            assert.equal(D2.writes, 0)
        }
    }

    // A save from an editor opened before the emails went out keeps the mark.
    {
        const b = { CNA_private: {} }
        asf.keepEmailed({ CNA_private: { emailed: 'yes' } }, b)
        assert.equal(b.CNA_private.emailed, 'yes')
        const c = {}
        asf.keepEmailed({ CNA_private: { emailed: 'yes' } }, c)
        assert.equal(c.CNA_private.emailed, 'yes')
        const d = { CNA_private: {} }
        asf.keepEmailed(null, d)
        asf.keepEmailed({ CNA_private: {} }, d)
        assert.deepEqual(d, { CNA_private: {} })
    }
    console.log('markemailed: all tests passed')
}

main().catch((e) => { console.error(e); process.exit(1) })
