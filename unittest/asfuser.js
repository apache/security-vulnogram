const assert = require('node:assert').strict
const conf = require('../config/conf')
const asf = require('../custom/asf.js')

// PMC membership and committer access derived from the OIDC groups claim.
const claims = (groups) => ({ nickname: 'alice', email: 'alice@apache.org', given_name: 'Alice', groups: groups })

const user = asf.asfuserfromclaims(claims(['airflow', 'airflow-pmc', 'tomcat', 'security', 'security-pmc']))
assert.equal(user.username, 'alice')
assert.equal(user.email, 'alice@apache.org')
assert.equal(user.name, 'Alice')
assert.deepEqual(user.pmcs, ['airflow', 'security', 'tomcat'])

// A committer of a project with a security list is allowed, a committer of
// any other project is not.
assert.deepEqual(asf.asfuserfromclaims(claims(['kafka'])).pmcs, ['kafka'])
assert.deepEqual(asf.asfuserfromclaims(claims(['abdera'])).pmcs, [])
assert.deepEqual(asf.asfuserfromclaims(claims(['abdera-pmc'])).pmcs, ['abdera'])

// Records without a groups claim get no access.
assert.deepEqual(asf.asfuserfromclaims(claims(undefined)).pmcs, [])
assert.deepEqual(asf.asfuserfromclaims({ nickname: 'bob' }).pmcs, [])

console.log('asfuser: all tests passed')
