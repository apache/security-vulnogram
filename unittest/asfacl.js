const assert = require('node:assert').strict
const conf = require('../config/conf')
const asf = require('../custom/asf.js')

const admin = conf.admingroupname
const rec = (owner) => ({ body: { CNA_private: owner ? { owner } : {} } })

// Records of owned sections are visible to their PMC and the security team only.
assert.equal(asf.asfdocacl('cve5', rec('airflow'), ['airflow']), true)
assert.equal(asf.asfdocacl('cve5', rec('tomcat'), ['airflow']), false)
assert.equal(asf.asfdocacl('cve5', rec('tomcat'), [admin]), true)
assert.equal(asf.asfdocacl('cve', rec('tomcat'), ['airflow']), false)
// No owner, or no record: security team only.
assert.equal(asf.asfdocacl('cve5', rec(), ['airflow']), false)
assert.equal(asf.asfdocacl('cve5', rec(), [admin]), true)
assert.equal(asf.asfdocacl('cve5', null, ['airflow']), false)
assert.equal(asf.asfdocacl('cve5', null, [admin]), true)
// Sections without PMC ownership are not restricted.
assert.equal(asf.asfdocacl('cvss4', rec('tomcat'), ['airflow']), true)

assert.deepEqual(asf.asfownerquery('cve5', ['airflow', 'tomcat']),
    { 'body.CNA_private.owner': { '$in': ['airflow', 'tomcat'] } })
assert.deepEqual(asf.asfownerquery('cve5', ['airflow', admin]), {})
assert.deepEqual(asf.asfownerquery('nvd', ['airflow']), {})

assert.equal(asf.ownerCleared(rec('airflow').body, rec('airflow').body), false)
assert.equal(asf.ownerCleared(rec('airflow').body, rec('tomcat').body), false)
assert.equal(asf.ownerCleared(rec('airflow').body, rec().body), true)
assert.equal(asf.ownerCleared(rec('airflow').body, {}), true)

// Once READY, the advisory content is read-only for PMC members.
const cna = () => ({
    title: 'A problem',
    descriptions: [{ value: 'Some text' }],
    references: [{ url: 'https://example.org/report' }]
})
const ready5 = (changes) => ({
    CNA_private: Object.assign({ state: 'READY' }, changes && changes.private),
    containers: { cna: Object.assign(cna(), changes && changes.cna) }
})
const editacl = (oldBody, newBody, pmcs) => asf.asfreadyeditacl(oldBody, newBody, pmcs)

assert.equal(editacl(ready5(), ready5(), ['airflow']), true)
// References and the private email bookkeeping stay editable.
assert.equal(editacl(ready5(), ready5({
    cna: { references: [{ url: 'https://lists.apache.org/thread/example', tags: ['vendor-advisory'] }] }
}), ['airflow']), true)
assert.equal(editacl(ready5(), ready5({ private: { emailed: 'yes', userslist: 'users@airflow.apache.org' } }), ['airflow']), true)
// The advisory and the state do not.
assert.equal(editacl(ready5(), ready5({ cna: { title: 'Another problem' } }), ['airflow']), false)
assert.equal(editacl(ready5(), ready5({ cna: { descriptions: [{ value: 'Changed' }] } }), ['airflow']), false)
assert.equal(editacl(ready5(), ready5({ private: { state: 'DRAFT' } }), ['airflow']), false)
// The security team can still change anything, and other states are unaffected.
assert.equal(editacl(ready5(), ready5({ cna: { title: 'Another problem' } }), [admin]), true)
assert.equal(editacl(ready5(), ready5({ cna: { title: 'Another problem' } }), ['airflow', admin]), true)
assert.equal(editacl({
    CNA_private: { state: 'DRAFT' },
    containers: { cna: cna() }
}, ready5({ cna: { title: 'Another problem' } }), ['airflow']), true)
assert.equal(editacl(null, ready5({ cna: { title: 'Another problem' } }), ['airflow']), true)

// CVE 4 records follow the same rule.
const ready4 = (changes) => ({
    CVE_data_meta: Object.assign({ STATE: 'READY', TITLE: 'A problem' }, changes && changes.meta),
    description: { description_data: [{ value: 'Some text' }] },
    references: { reference_data: [{ url: 'https://example.org/report' }] }
})
assert.equal(editacl(ready4(), ready4(), ['airflow']), true)
assert.equal(editacl(ready4(), ready4({
    meta: { TITLE: 'Another problem' }
}), ['airflow']), false)
assert.equal(editacl(ready4(), ready4({
    references: { reference_data: [{ url: 'https://lists.apache.org/thread/example' }] }
}), ['airflow']), true)
assert.equal(editacl(ready4(), ready4({ meta: { STATE: 'DRAFT' } }), ['airflow']), false)
assert.equal(editacl(ready4(), ready4({ meta: { TITLE: 'Another problem' } }), [admin]), true)

// asfdocacl and asfownerquery encode the same rule and must agree.
const matches = (query, doc) => {
    const cond = query['body.CNA_private.owner']
    return cond === undefined || cond['$in'].includes(doc.body.CNA_private.owner)
}
for (const section of ['cve', 'cve5', 'cvss4', 'nvd']) {
    for (const owner of ['airflow', 'tomcat', admin, undefined]) {
        for (const pmcs of [['airflow'], ['airflow', 'tomcat'], [admin], ['airflow', admin], []]) {
            assert.equal(matches(asf.asfownerquery(section, pmcs), rec(owner)),
                asf.asfdocacl(section, rec(owner), pmcs),
                `${section} owner=${owner} pmcs=${pmcs}`)
        }
    }
}

console.log('asfacl: all tests passed')
